"""Read-only discovery of backup coverage. Only List/Describe/Get calls are made. A service that cannot be read is
recorded as a reason code and the rest still runs, so one denied permission never hides everything else."""
from collections.abc import Callable

from app.backups.records import BackupRec, Inventory, ResourceRec
from app.watchdog.aws import AwsError, map_error

CRITICAL_TAGS = ("critical", "backup-critical")
GB = 1024 ** 3


def _tagged(tags) -> bool:
    for t in tags or []:
        if str(t.get("Key", "")).lower() in CRITICAL_TAGS and str(t.get("Value", "")).lower() in ("true", "yes", "1"):
            return True
    return False


def _guard(inv: Inventory, service: str, fn) -> None:
    try:
        fn()
    except AwsError as e:
        inv.errors[service] = e.reason
    except (KeyError, TypeError, ValueError):
        inv.errors[service] = "invalid_response"
    except Exception as e:  # noqa: BLE001 - mapped to a reason code, never the provider text
        inv.errors[service] = map_error(e).reason


def discover(make: Callable, regions: list[str]) -> Inventory:
    inv = Inventory()
    for region in regions:
        _guard(inv, f"rds:{region}", lambda r=region: _rds(inv, make("rds", r), r))
        _guard(inv, f"dynamodb:{region}", lambda r=region: _dynamo(inv, make("dynamodb", r), r))
        _guard(inv, f"efs:{region}", lambda r=region: _efs(inv, make("efs", r), r))
        _guard(inv, f"ebs:{region}", lambda r=region: _ebs(inv, make("ec2", r), r))
        _guard(inv, f"backup:{region}", lambda r=region: _backup(inv, make("backup", r), r))
    _guard(inv, "s3", lambda: _s3(inv, make("s3", None)))
    return inv


def _pages(client, op: str, key: str, **kw):
    for page in client.get_paginator(op).paginate(**kw):
        yield from page[key]


def _rds(inv: Inventory, c, region: str) -> None:
    by_id: dict[str, str] = {}
    for d in _pages(c, "describe_db_instances", "DBInstances"):
        by_id[d["DBInstanceIdentifier"]] = d["DBInstanceArn"]
        inv.resources.append(ResourceRec("rds", d["DBInstanceArn"], d["DBInstanceIdentifier"], region, float(d.get("AllocatedStorage", 0)), False))
    for s in _pages(c, "describe_db_snapshots", "DBSnapshots", SnapshotType="manual"):
        arn = by_id.get(s.get("DBInstanceIdentifier", ""))
        if arn and s.get("SnapshotCreateTime"):
            inv.backups.append(BackupRec(arn, s["SnapshotCreateTime"], s.get("Status") == "available", region, "native_snapshot", False, s.get("DBSnapshotArn", "")))


def _dynamo(inv: Inventory, c, region: str) -> None:
    for page in c.get_paginator("list_tables").paginate():
        for name in page["TableNames"]:
            t = c.describe_table(TableName=name)["Table"]
            inv.resources.append(ResourceRec("dynamodb", t["TableArn"], name, region, float(t.get("TableSizeBytes", 0)) / GB))


def _efs(inv: Inventory, c, region: str) -> None:
    for fs in _pages(c, "describe_file_systems", "FileSystems"):
        inv.resources.append(ResourceRec("efs", fs["FileSystemArn"], fs.get("Name") or fs["FileSystemId"], region,
                                         float(fs.get("SizeInBytes", {}).get("Value", 0)) / GB))


def _ebs(inv: Inventory, c, region: str) -> None:
    vols: dict[str, str] = {}
    for v in _pages(c, "describe_volumes", "Volumes"):
        arn = f"arn:aws:ec2:{region}::volume/{v['VolumeId']}"
        vols[v["VolumeId"]] = arn
        inv.resources.append(ResourceRec("ebs", arn, v["VolumeId"], region, float(v.get("Size", 0)), _tagged(v.get("Tags")), v.get("State") == "in-use"))
    for s in _pages(c, "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        arn = vols.get(s.get("VolumeId", ""))
        if arn:
            inv.backups.append(BackupRec(arn, s["StartTime"], s.get("State") == "completed", region, "native_snapshot"))


def _backup(inv: Inventory, c, region: str) -> None:
    for page in c.get_paginator("list_protected_resources").paginate():
        inv.covered.update(r["ResourceArn"] for r in page["Results"])
    for vault in _pages(c, "list_backup_vaults", "BackupVaultList"):
        locked = bool(vault.get("Locked"))
        for rp in _pages(c, "list_recovery_points_by_backup_vault", "RecoveryPoints", BackupVaultName=vault["BackupVaultName"]):
            inv.backups.append(BackupRec(rp["ResourceArn"], rp["CreationDate"], rp.get("Status") == "COMPLETED", region, "aws_backup", locked))


def _s3(inv: Inventory, c) -> None:
    for b in c.list_buckets()["Buckets"]:
        name = b["Name"]
        region = c.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        tags = []
        try:
            tags = c.get_bucket_tagging(Bucket=name)["TagSet"]
        except Exception:  # noqa: BLE001 - no tags is normal
            tags = []
        versioning = c.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
        lock = replicated = False
        try:
            lock = c.get_object_lock_configuration(Bucket=name)["ObjectLockConfiguration"].get("ObjectLockEnabled") == "Enabled"
        except Exception:  # noqa: BLE001 - "not configured" is an error response, not a failure
            lock = False
        try:
            replicated = bool(c.get_bucket_replication(Bucket=name)["ReplicationConfiguration"].get("Rules"))
        except Exception:  # noqa: BLE001
            replicated = False
        inv.resources.append(ResourceRec("s3", f"arn:aws:s3:::{name}", name, region, 0.0, _tagged(tags), True, versioning, lock, replicated))
