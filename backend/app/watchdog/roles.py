"""Is the customer's role read-only? Two independent checks, both must pass, and anything we cannot
verify is rejected (fail closed):
1. Policy text: every Allow statement may only grant read-style actions (Get/List/Describe...) from
   a small set of prefixes, and never actions that read customer data or secrets. The one exception is
   AWS's own managed SecurityAudit policy, recognised by its exact ARN (see TRUSTED_AWS_MANAGED).
2. IAM policy simulation of a fixed list of dangerous actions must report none as allowed.
This is a best-effort safety net, not a proof: simulation does not model every control (for example
service control policies), so the docs say so and the check re-runs before every scan."""
import fnmatch
import re
from dataclasses import dataclass

from app.watchdog.aws import AwsError, AwsSession

ARN_RE = re.compile(r"^arn:aws:iam::(\d{12}):role/([A-Za-z0-9+=,.@_/-]{1,512})$")
ACCOUNT_RE = re.compile(r"^\d{12}$")

READ_NAME = re.compile(r"^(Get|List|Describe|BatchGet|Lookup|Search)[A-Za-z0-9]*$")
SAFE_EXTRA = {   # not read-named, but read-only and needed for the checks
    "iam:simulateprincipalpolicy", "iam:generatecredentialreport", "iam:generateservicelastaccesseddetails",
    "sts:getcalleridentity", "access-analyzer:validatepolicy",
}
DATA_READ = [    # read-named actions that expose customer data or secrets: never allowed
    "s3:GetObject*", "s3:GetObjectVersion*", "secretsmanager:GetSecretValue", "ssm:GetParameter*",
    "ssm:GetParametersByPath", "lambda:GetFunction", "lambda:GetLayerVersion", "ecr:GetDownloadUrlForLayer",
    "ecr:BatchGetImage", "athena:GetQueryResults", "kinesis:GetRecords", "dynamodb:GetItem",
    "dynamodb:BatchGetItem", "codecommit:GetBlob", "codecommit:GetFile", "logs:GetLogEvents",
    "logs:GetQueryResults", "cloudformation:GetTemplate", "sqs:ReceiveMessage", "kms:Decrypt",
    "rds-db:connect", "glue:GetTable*", "ssm:GetDocument",
]
# AWS-maintained read-only audit policy. AWS keeps adding actions to it (Check*, Select*, Query*, Validate*...), so its text is not name-scanned.
# Matched by its exact ARN (account part "aws"): a customer-managed or inline policy with the same NAME has another ARN and is still scanned.
# The IAM simulation below still has to deny every dangerous action, whatever this policy contains.
TRUSTED_AWS_MANAGED = frozenset({"arn:aws:iam::aws:policy/SecurityAudit"})
SIMULATED = [    # one dangerous action per area; none may be allowed
    "iam:CreateUser", "iam:CreateAccessKey", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:PassRole",
    "iam:UpdateAssumeRolePolicy", "sts:AssumeRole", "s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy",
    "s3:GetObject", "ec2:RunInstances", "ec2:TerminateInstances", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:DeleteVolume", "rds:DeleteDBInstance", "lambda:InvokeFunction", "lambda:UpdateFunctionCode",
    "kms:Decrypt", "kms:ScheduleKeyDeletion", "secretsmanager:GetSecretValue", "ssm:SendCommand",
    "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "organizations:LeaveOrganization",
    "dynamodb:DeleteTable", "sns:Publish", "sqs:SendMessage",
]


@dataclass(frozen=True)
class RoleCheck:
    ok: bool
    violations: tuple[str, ...] = ()      # short, non-secret reason codes
    error: str | None = None              # set when we could not verify (not a verdict)


def parse_role_arn(arn: str, account_id: str) -> str | None:
    """The role ARN if it is a well-formed IAM role in the stated account, else None."""
    m = ARN_RE.fullmatch(arn or "")
    if not m or not ACCOUNT_RE.match(account_id or "") or m.group(1) != account_id:
        return None
    return arn


def _as_list(v) -> list[str]:
    return [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _action_ok(pattern: str) -> bool:
    p = pattern.strip().lower()
    if ":" not in p:
        return False
    if any(fnmatch.fnmatchcase(d.lower(), p) or fnmatch.fnmatchcase(p, d.lower()) for d in DATA_READ):
        return False
    if p in SAFE_EXTRA:
        return True
    name = pattern.split(":", 1)[1]
    return bool(READ_NAME.match(name.replace("*", "X"))) and not name.startswith("*")


def policy_violations(doc: dict) -> list[str]:
    out: list[str] = []
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return ["unreadable_policy"]
    for s in stmts:
        if not isinstance(s, dict):
            out.append("unreadable_policy")
            continue
        if s.get("Effect") != "Allow":
            continue
        if "NotAction" in s:
            out.append("allows:NotAction")
            continue
        for a in _as_list(s.get("Action")):
            if not _action_ok(a):
                out.append(f"allows:{a}"[:80])
    return sorted(set(out))


def check_read_only(session: AwsSession) -> RoleCheck:
    try:
        violations: list[str] = []
        for p in session.role_policies():
            if p.arn in TRUSTED_AWS_MANAGED:
                continue
            violations += policy_violations(p.document)
        sim = session.simulate(SIMULATED)
    except AwsError as e:
        return RoleCheck(False, error=e.reason)
    violations += [f"can:{a}" for a, allowed in sorted(sim.items()) if allowed]
    if set(sim) != set(SIMULATED):          # a partial answer cannot prove anything
        return RoleCheck(False, error="invalid_response")
    return RoleCheck(not violations, tuple(sorted(set(violations))))
