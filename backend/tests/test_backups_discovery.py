from datetime import datetime, timezone
from types import SimpleNamespace

from app.backups.discovery import discover
from app.watchdog.aws import AwsError, BotoSession

T = datetime(2026, 11, 30, tzinfo=timezone.utc)


class Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return self.pages


class Client:
    """A fake boto client: get_paginator(op) returns the configured pages, other calls return configured values."""
    def __init__(self, pages=None, calls=None, raises=None):
        self.pages, self.calls, self.raises, self.log = pages or {}, calls or {}, raises or {}, []

    def get_paginator(self, op):
        self.log.append(op)
        if op in self.raises:
            raise self.raises[op]
        return Pager(self.pages.get(op, []))

    def __getattr__(self, name):
        def call(**kw):
            self.log.append(name)
            if name in self.raises:
                raise self.raises[name]
            v = self.calls[name]
            return v(**kw) if callable(v) else v
        return call


def factory(clients):
    return lambda service, region=None: clients[service]


def clients():
    return {
        "rds": Client({"describe_db_instances": [{"DBInstances": [{"DBInstanceIdentifier": "orders", "DBInstanceArn": "arn:rds:orders", "AllocatedStorage": 200}]}],
                       "describe_db_snapshots": [{"DBSnapshots": [{"DBInstanceIdentifier": "orders", "SnapshotCreateTime": T, "Status": "available"}]}]}),
        "dynamodb": Client({"list_tables": [{"TableNames": ["sessions"]}]}, {"describe_table": {"Table": {"TableArn": "arn:ddb:sessions", "TableSizeBytes": 2 * 1024 ** 3}}}),
        "efs": Client({"describe_file_systems": [{"FileSystems": [{"FileSystemArn": "arn:efs:1", "FileSystemId": "fs-1", "SizeInBytes": {"Value": 1024 ** 3}}]}]}),
        "ec2": Client({"describe_volumes": [{"Volumes": [{"VolumeId": "vol-1", "Size": 50, "State": "in-use", "Tags": [{"Key": "Critical", "Value": "true"}]},
                                                         {"VolumeId": "vol-2", "Size": 10, "State": "available"}]}],
                       "describe_snapshots": [{"Snapshots": [{"VolumeId": "vol-1", "StartTime": T, "State": "completed"}]}]}),
        "backup": Client({"list_protected_resources": [{"Results": [{"ResourceArn": "arn:rds:orders"}]}],
                          "list_backup_vaults": [{"BackupVaultList": [{"BackupVaultName": "v", "Locked": True}]}],
                          "list_recovery_points_by_backup_vault": [{"RecoveryPoints": [{"ResourceArn": "arn:rds:orders", "CreationDate": T, "Status": "COMPLETED"}]}]}),
        "s3": Client(calls={"list_buckets": {"Buckets": [{"Name": "files"}]}, "get_bucket_location": {"LocationConstraint": "ap-south-1"},
                            "get_bucket_tagging": {"TagSet": [{"Key": "critical", "Value": "yes"}]}, "get_bucket_versioning": {"Status": "Enabled"},
                            "get_object_lock_configuration": {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}},
                            "get_bucket_replication": {"ReplicationConfiguration": {"Rules": [{"ID": "r"}]}}}),
    }


def test_inventory_normalises_every_service():
    inv = discover(factory(clients()), ["us-east-1"])
    by = {r.name: r for r in inv.resources}
    assert set(by) == {"orders", "sessions", "fs-1", "vol-1", "vol-2", "files"} and inv.errors == {}
    assert by["orders"].size_gb == 200 and by["sessions"].size_gb == 2 and by["fs-1"].size_gb == 1
    assert by["vol-1"].tagged_critical and by["vol-1"].in_use and not by["vol-2"].in_use
    s3 = by["files"]
    assert (s3.region, s3.tagged_critical, s3.versioning, s3.object_lock, s3.replicated) == ("ap-south-1", True, True, True, True)
    assert {(b.kind, b.vault_locked) for b in inv.backups} == {("native_snapshot", False), ("aws_backup", True)}
    assert len(inv.backups) == 3 and inv.covered == {"arn:rds:orders"}


def test_only_read_calls_are_made():
    cs = clients()
    discover(factory(cs), ["us-east-1"])
    calls = [c for client in cs.values() for c in client.log]
    assert calls and all(c.startswith(("describe_", "list_", "get_")) for c in calls), calls


def test_one_denied_service_is_a_reason_code_and_the_rest_still_runs():
    cs = clients()
    cs["rds"] = Client(raises={"describe_db_instances": AwsError("access_denied")})
    cs["efs"] = Client(raises={"describe_file_systems": KeyError("x")})
    inv = discover(factory(cs), ["us-east-1"])
    assert inv.errors == {"rds:us-east-1": "access_denied", "efs:us-east-1": "invalid_response"}
    assert {r.name for r in inv.resources} == {"sessions", "vol-1", "vol-2", "files"}


def test_boto_session_wires_discovery_and_refuses_without_a_client_factory():
    s = BackupSession = BotoSession("arn:aws:iam::1:role/W", None, make_client=factory(clients()))
    assert len(s.backup_inventory(["us-east-1"]).resources) == 6
    import pytest
    with pytest.raises(AwsError):
        BotoSession("arn:aws:iam::1:role/W", None).backup_inventory(["us-east-1"])
    assert SimpleNamespace  # keep import used
    assert BackupSession is s


def test_every_action_in_the_customer_role_template_passes_the_read_only_check():
    import re
    from pathlib import Path

    from app.watchdog.roles import _action_ok
    doc = (Path(__file__).resolve().parents[2] / "docs" / "aws-readonly-role.yaml").read_text()
    actions = re.findall(r"^\s+- ([a-z0-9-]+:[A-Za-z*]+)\s*(?:#.*)?$", doc, re.M)
    assert "backup:List*" in actions and "s3:GetBucketVersioning" in actions
    assert [a for a in actions if not _action_ok(a)] == []


def test_the_terraform_and_cloudformation_templates_grant_the_same_extra_actions():
    import re
    from pathlib import Path
    docs = Path(__file__).resolve().parents[2] / "docs"
    yaml_actions = set(re.findall(r"^\s+- ([a-z0-9-]+:[A-Za-z*]+)\s*(?:#.*)?$", (docs / "aws-readonly-role.yaml").read_text(), re.M))
    tf_actions = set(re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', (docs / "aws-readonly-role.tf").read_text()))
    assert yaml_actions - {"sts:ExternalId"} <= tf_actions, sorted(yaml_actions - tf_actions)
