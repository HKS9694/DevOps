"""AWS access behind an interface. Read-only by construction: the only calls made are STS
AssumeRole into the customer's role and read/list/simulate calls through it. Short-lived
credentials live in memory only; error messages carry reason codes, never AWS response bodies."""
from dataclasses import dataclass, field
from typing import Callable, Protocol


class AwsError(Exception):
    """reason: cannot_assume | access_denied | throttled | unavailable | timeout | invalid_response"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PolicyDoc:
    name: str
    document: dict
    arn: str = ""          # set for attached managed policies only; inline policies have no ARN


class AwsSession(Protocol):
    """One assumed-role session in a customer account."""

    def role_policies(self) -> list[PolicyDoc]:
        """Attached managed policies (default version) and inline policies of the role."""

    def simulate(self, actions: list[str]) -> dict[str, bool]:
        """action -> whether the role's effective policies allow it (IAM policy simulation)."""

    def env(self) -> dict[str, str]:
        """Short-lived credentials as environment variables, for the isolated scan process only."""

    def backup_inventory(self, regions: list[str]):
        """Read-only inventory for the Backup Restore Verifier (app.backups.records.Inventory)."""

    def iam_keys(self) -> list:
        """Metadata of every IAM user access key (API Key Watch): ids are masked by the caller, secrets are never read."""

    def cost_data(self):
        """Read-only cost data source (see watchdog.cost.CostData)."""


class AwsConnector(Protocol):
    def assume(self, account_id: str, role_arn: str, external_id: str) -> AwsSession: ...


@dataclass
class FakeAwsSession:
    policies: list[PolicyDoc] = field(default_factory=list)
    allowed: set[str] = field(default_factory=set)       # actions the simulator reports as allowed
    fail: str | None = None                              # reason raised by every call
    cost: object = None                                  # a FakeCostData
    keys: list = field(default_factory=list)             # KeyRecord list returned by iam_keys
    inventory: object = None                             # an app.backups.records.Inventory

    def role_policies(self):
        if self.fail:
            raise AwsError(self.fail)
        return list(self.policies)

    def simulate(self, actions):
        if self.fail:
            raise AwsError(self.fail)
        return {a: a in self.allowed for a in actions}

    def iam_keys(self):
        if self.fail:
            raise AwsError(self.fail)
        return list(self.keys)

    def backup_inventory(self, regions):
        if self.fail:
            raise AwsError(self.fail)
        from app.backups.records import Inventory
        return self.inventory if self.inventory is not None else Inventory()

    def cost_data(self):
        from app.watchdog.cost import FakeCostData
        if self.cost is None:
            self.cost = FakeCostData()
        return self.cost

    def env(self):
        return {"AWS_ACCESS_KEY_ID": "AKIAFAKEFAKEFAKE", "AWS_SECRET_ACCESS_KEY": "fake-secret", "AWS_SESSION_TOKEN": "fake-token"}


@dataclass
class FakeAwsConnector:
    sessions: dict[str, FakeAwsSession] = field(default_factory=dict)   # role_arn -> session
    external_ids: dict[str, str] = field(default_factory=dict)          # role_arn -> expected id
    calls: list[tuple[str, str]] = field(default_factory=list)
    fail: str | None = None

    def assume(self, account_id, role_arn, external_id):
        self.calls.append((role_arn, external_id))
        if self.fail:
            raise AwsError(self.fail)
        if role_arn not in self.sessions or self.external_ids.get(role_arn, external_id) != external_id:
            raise AwsError("cannot_assume")
        return self.sessions[role_arn]


# ---------------------------------------------------------------- real implementation (boto3)
_CODES = {
    "AccessDenied": "cannot_assume", "AccessDeniedException": "access_denied",
    "ExpiredToken": "cannot_assume", "InvalidClientTokenId": "cannot_assume",
    "Throttling": "throttled", "ThrottlingException": "throttled", "RequestLimitExceeded": "throttled",
    "DataUnavailableException": "no_data", "ServiceUnavailable": "unavailable", "InternalFailure": "unavailable",
    "NoSuchEntity": "access_denied", "MalformedPolicyDocument": "invalid_response",
}


def map_error(e: Exception, assuming: bool = False) -> AwsError:
    """Reason code only. The botocore message can echo ARNs and request ids, so it is dropped."""
    from botocore.exceptions import (
        BotoCoreError,
        ClientError,
        ConnectTimeoutError,
        ReadTimeoutError,
    )
    if isinstance(e, (ConnectTimeoutError, ReadTimeoutError)):
        return AwsError("timeout")
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "AccessDeniedException") and not assuming:
            return AwsError("access_denied")
        return AwsError(_CODES.get(code, "unavailable"))
    if isinstance(e, BotoCoreError):
        return AwsError("unavailable")
    return AwsError("unavailable")


class BotoSession:
    def __init__(self, role_arn: str, iam, env: dict[str, str] | None = None, make_client=None):
        self._role_arn, self._iam, self._env, self._make = role_arn, iam, env or {}, make_client

    def cost_data(self):
        from app.watchdog.cost import BotoCostData
        if self._make is None:
            raise AwsError("unavailable")
        if getattr(self, "_cost", None) is None:               # one per session, so a bill read once in a scan is not read (and billed) twice
            self._cost = BotoCostData(self._make)
        return self._cost

    def __repr__(self) -> str:   # never show credentials
        return "BotoSession()"

    def env(self) -> dict[str, str]:
        return dict(self._env)

    @property
    def _role_name(self) -> str:
        return self._role_arn.split(":role/", 1)[1].rsplit("/", 1)[-1]

    def role_policies(self) -> list[PolicyDoc]:
        out: list[PolicyDoc] = []
        try:
            name = self._role_name
            for page in self._iam.get_paginator("list_attached_role_policies").paginate(RoleName=name):
                for p in page["AttachedPolicies"]:
                    meta = self._iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]
                    ver = self._iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=meta["DefaultVersionId"])
                    out.append(PolicyDoc(p["PolicyName"], ver["PolicyVersion"]["Document"], p["PolicyArn"]))
            for page in self._iam.get_paginator("list_role_policies").paginate(RoleName=name):
                for pname in page["PolicyNames"]:
                    doc = self._iam.get_role_policy(RoleName=name, PolicyName=pname)["PolicyDocument"]
                    out.append(PolicyDoc(pname, doc))
        except (KeyError, TypeError, ValueError):
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001 - mapped to a reason code
            raise map_error(e) from None
        return out

    def backup_inventory(self, regions: list[str]):
        from app.backups.discovery import discover
        if self._make is None:
            raise AwsError("unavailable")
        return discover(self._make, regions)

    def iam_keys(self) -> list:
        """Read-only: ListUsers, ListAccessKeys, GetAccessKeyLastUsed and the policy lists/gets (all inside SecurityAudit)."""
        from app.keys.privilege import aws_privilege
        from app.keys.records import KeyRecord, mask
        iam = self._iam
        out: list[KeyRecord] = []
        try:
            for page in iam.get_paginator("list_users").paginate():
                for u in page["Users"][:]:
                    name = u["UserName"]
                    keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
                    if not keys:
                        continue
                    attached: list[str] = []
                    docs: list[dict] = []
                    for pol in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
                        attached.append(pol["PolicyName"])
                        meta = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"]
                        docs.append(iam.get_policy_version(PolicyArn=pol["PolicyArn"], VersionId=meta["DefaultVersionId"])["PolicyVersion"]["Document"])
                    for pname in iam.list_user_policies(UserName=name)["PolicyNames"]:
                        docs.append(iam.get_user_policy(UserName=name, PolicyName=pname)["PolicyDocument"])
                    for g in iam.list_groups_for_user(UserName=name)["Groups"]:
                        for pol in iam.list_attached_group_policies(GroupName=g["GroupName"])["AttachedPolicies"]:
                            attached.append(pol["PolicyName"])
                            meta = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"]
                            docs.append(iam.get_policy_version(PolicyArn=pol["PolicyArn"], VersionId=meta["DefaultVersionId"])["PolicyVersion"]["Document"])
                    priv, detail = aws_privilege(attached, docs)
                    for k in keys:
                        used = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
                        out.append(KeyRecord("aws_iam", k["AccessKeyId"], mask(k["AccessKeyId"]), name, "access_key", k.get("CreateDate"),
                                             used.get("LastUsedDate"), priv, detail, k.get("Status") == "Active"))
        except (KeyError, TypeError, ValueError):
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001
            raise map_error(e) from None
        return out

    def simulate(self, actions: list[str]) -> dict[str, bool]:
        result = {a: False for a in actions}
        try:
            for i in range(0, len(actions), 100):
                chunk = actions[i:i + 100]
                for page in self._iam.get_paginator("simulate_principal_policy").paginate(
                        PolicySourceArn=self._role_arn, ActionNames=chunk, ResourceArns=["*"]):
                    for r in page["EvaluationResults"]:
                        result[r["EvalActionName"]] = r["EvalDecision"] == "allowed"
        except (KeyError, TypeError):
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001
            raise map_error(e) from None
        return result


class BotoConnector:
    """Assumes the customer's role from this service's own AWS identity (default credential chain,
    which must hold sts:AssumeRole and nothing else). `client_factory` is for tests."""

    def __init__(self, client_factory: Callable[..., object] | None = None):
        self._factory = client_factory

    def _client(self, service: str, **kw):
        if self._factory:
            return self._factory(service, **kw)
        import boto3
        from botocore.config import Config
        cfg = Config(connect_timeout=5, read_timeout=15, retries={"max_attempts": 3, "mode": "standard"})
        return boto3.client(service, config=cfg, **kw)

    def assume(self, account_id: str, role_arn: str, external_id: str) -> AwsSession:
        try:
            r = self._client("sts").assume_role(RoleArn=role_arn, RoleSessionName="it-helpdesk-watchdog",
                                                ExternalId=external_id, DurationSeconds=3600)
            c = r["Credentials"]
            iam = self._client("iam", aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                               aws_session_token=c["SessionToken"])
        except KeyError:
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001
            raise map_error(e, assuming=True) from None
        creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                 "aws_session_token": c["SessionToken"]}
        return BotoSession(role_arn, iam, {"AWS_ACCESS_KEY_ID": c["AccessKeyId"], "AWS_SECRET_ACCESS_KEY": c["SecretAccessKey"],
                                           "AWS_SESSION_TOKEN": c["SessionToken"]},
                           lambda service, region=None: self._client(service, region_name=region, **creds) if region
                           else self._client(service, **creds))
