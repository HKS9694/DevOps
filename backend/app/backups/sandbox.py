"""The sandbox side of test restores, behind an interface. A sandbox is a SEPARATE AWS account and role the customer creates for this purpose.
Nothing here ever touches the production account. Everything created is named with a run prefix so cleanup can find and verify it."""
import re
from dataclasses import dataclass, field
from typing import Protocol

from app.watchdog.aws import AwsError, BotoConnector, BotoSession, PolicyDoc, map_error

RUN_PREFIX = "ithd-rt-"
INSTANCE_CLASS = "db.t3.medium"
TAG_KEY = "it-helpdesk-restore-test"
ID_RE = re.compile(r"^ithd-rt-\d{1,9}-[a-z0-9]{6}$")


class SandboxSession(Protocol):
    def role_policies(self) -> list[PolicyDoc]: ...
    def restore_rds(self, snapshot_ref: str, instance_id: str, region: str, tag: str) -> None:
        """Starts a restore of the snapshot into a small, private, tagged instance. Returns immediately."""
    def rds_status(self, instance_id: str, region: str) -> str:
        """creating | available | failed | missing"""
    def delete_rds(self, instance_id: str, region: str) -> None: ...
    def leftovers(self, test_id: int, region: str) -> list[str]:
        """Ids of anything still carrying this run's prefix."""


class SandboxConnector(Protocol):
    def assume(self, account_id: str, role_arn: str, external_id: str) -> SandboxSession: ...


@dataclass
class FakeSandboxSession:
    policies: list[PolicyDoc] = field(default_factory=list)
    statuses: list[str] = field(default_factory=lambda: ["creating", "available"])   # consumed one per poll, the last one repeats
    restore_error: str | None = None          # reason code raised by restore_rds
    delete_error: str | None = None
    keeps_instances: bool = False             # a delete that silently does not work (to test leftover detection)
    instances: dict[str, str] = field(default_factory=dict)       # id -> snapshot ref
    log: list[tuple] = field(default_factory=list)

    def role_policies(self):
        return list(self.policies)

    def restore_rds(self, snapshot_ref, instance_id, region, tag):
        self.log.append(("restore", snapshot_ref, instance_id, region, tag))
        if self.restore_error:
            raise AwsError(self.restore_error)
        self.instances[instance_id] = snapshot_ref

    def rds_status(self, instance_id, region):
        self.log.append(("status", instance_id))
        if instance_id not in self.instances:
            return "missing"
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]

    def delete_rds(self, instance_id, region):
        self.log.append(("delete", instance_id))
        if self.delete_error:
            raise AwsError(self.delete_error)
        if not self.keeps_instances:
            self.instances.pop(instance_id, None)

    def leftovers(self, test_id, region):
        return [i for i in self.instances if i.startswith(f"{RUN_PREFIX}{test_id}-")]


@dataclass
class FakeSandboxConnector:
    sessions: dict[str, FakeSandboxSession] = field(default_factory=dict)     # role_arn -> session
    calls: list[tuple[str, str]] = field(default_factory=list)
    fail: str | None = None

    def assume(self, account_id, role_arn, external_id):
        self.calls.append((account_id, role_arn))
        if self.fail:
            raise AwsError(self.fail)
        if role_arn not in self.sessions:
            raise AwsError("cannot_assume")
        return self.sessions[role_arn]


# ---------------------------------------------------------------- real implementation (boto3)
class BotoSandboxSession(BotoSession):
    def _rds(self, region: str):
        if self._make is None:
            raise AwsError("unavailable")
        return self._make("rds", region)

    def restore_rds(self, snapshot_ref, instance_id, region, tag):
        try:
            self._rds(region).restore_db_instance_from_db_snapshot(
                DBInstanceIdentifier=instance_id, DBSnapshotIdentifier=snapshot_ref, DBInstanceClass=INSTANCE_CLASS, PubliclyAccessible=False,
                MultiAZ=False, DeletionProtection=False, Tags=[{"Key": TAG_KEY, "Value": tag}])
        except AwsError:
            raise
        except Exception as e:  # noqa: BLE001
            err = map_error(e)
            code = getattr(getattr(e, "response", {}), "get", lambda *_: {})("Error", {}).get("Code", "") if hasattr(e, "response") else ""
            raise AwsError("snapshot_not_accessible" if code in ("DBSnapshotNotFound", "DBSnapshotNotFoundFault") else err.reason) from None

    def rds_status(self, instance_id, region):
        try:
            for page in self._rds(region).get_paginator("describe_db_instances").paginate(DBInstanceIdentifier=instance_id):
                for d in page["DBInstances"]:
                    s = d.get("DBInstanceStatus", "")
                    return "available" if s == "available" else "failed" if s in ("failed", "incompatible-restore", "incompatible-parameters") else "creating"
        except AwsError:
            raise
        except Exception as e:  # noqa: BLE001
            if hasattr(e, "response") and e.response.get("Error", {}).get("Code") in ("DBInstanceNotFound", "DBInstanceNotFoundFault"):
                return "missing"
            raise map_error(e) from None
        return "missing"

    def delete_rds(self, instance_id, region):
        if not ID_RE.match(instance_id):                    # we only ever delete what we named ourselves
            raise AwsError("refused")
        try:
            self._rds(region).delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
        except Exception as e:  # noqa: BLE001
            if hasattr(e, "response") and e.response.get("Error", {}).get("Code") in ("DBInstanceNotFound", "DBInstanceNotFoundFault"):
                return
            raise map_error(e) from None

    def leftovers(self, test_id, region):
        try:
            out = []
            for page in self._rds(region).get_paginator("describe_db_instances").paginate():
                out += [d["DBInstanceIdentifier"] for d in page["DBInstances"] if d["DBInstanceIdentifier"].startswith(f"{RUN_PREFIX}{test_id}-")]
            return out
        except AwsError:
            raise
        except Exception as e:  # noqa: BLE001
            raise map_error(e) from None


class BotoSandboxConnector(BotoConnector):
    def assume(self, account_id: str, role_arn: str, external_id: str):
        try:
            r = self._client("sts").assume_role(RoleArn=role_arn, RoleSessionName="it-helpdesk-restore-test", ExternalId=external_id, DurationSeconds=3600)
            c = r["Credentials"]
            creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"], "aws_session_token": c["SessionToken"]}
            iam = self._client("iam", **creds)
        except KeyError:
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001
            raise map_error(e, assuming=True) from None
        return BotoSandboxSession(role_arn, iam, {}, lambda service, region=None: self._client(service, region_name=region, **creds) if region else self._client(service, **creds))
