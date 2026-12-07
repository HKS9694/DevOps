import json
from urllib.parse import quote

import boto3
import pytest
from botocore.stub import Stubber

from app.watchdog.aws import AwsError, BotoConnector, FakeAwsSession, PolicyDoc
from app.watchdog.roles import SIMULATED, check_read_only, parse_role_arn, policy_violations

ARN = "arn:aws:iam::123456789012:role/it-helpdesk-readonly"


def doc(*actions, effect="Allow", key="Action"):
    return {"Version": "2012-10-17", "Statement": [{"Effect": effect, key: list(actions), "Resource": "*"}]}


# ---- ARN parsing
@pytest.mark.parametrize("arn,acct,ok", [
    (ARN, "123456789012", True),
    ("arn:aws:iam::123456789012:role/path/to/role", "123456789012", True),
    (ARN, "999999999999", False),                       # account mismatch
    ("arn:aws:iam::123456789012:user/bob", "123456789012", False),
    ("arn:aws:iam::123456789012:role/x y", "123456789012", False),
    ("arn:aws:iam::123456789012:role/x\n", "123456789012", False),
    ("arn:aws:s3:::bucket", "123456789012", False),
    ("", "123456789012", False),
    (ARN, "12345", False),
])
def test_parse_role_arn(arn, acct, ok):
    assert (parse_role_arn(arn, acct) is not None) is ok


# ---- policy text
@pytest.mark.parametrize("actions", [
    ["ec2:Describe*", "s3:GetBucketPolicy", "s3:ListAllMyBuckets", "iam:ListUsers", "iam:Get*"],
    ["iam:SimulatePrincipalPolicy", "iam:GenerateCredentialReport", "sts:GetCallerIdentity"],
    ["ce:GetCostAndUsage", "ce:GetCostForecast", "cloudwatch:GetMetricStatistics", "ec2:DescribeVolumes", "*:Describe*"],
])
def test_read_only_policies_pass(actions):
    assert policy_violations(doc(*actions)) == []


@pytest.mark.parametrize("action", [
    "*", "s3:*", "ec2:*", "s3:PutObject", "iam:CreateUser", "ec2:TerminateInstances", "sts:AssumeRole",
    "iam:PassRole", "s3:GetObject", "s3:Get*", "secretsmanager:GetSecretValue", "ssm:GetParameter",
    "ssm:Get*", "lambda:InvokeFunction", "kms:Decrypt", "dynamodb:Query", "sqs:ReceiveMessage",
    "Describe", "ec2:Delete*", "S3:PUTOBJECT",
])
def test_anything_that_writes_or_reads_data_is_flagged(action):
    assert policy_violations(doc(action)) == [f"allows:{action}"]


def test_notaction_and_garbage_are_flagged_and_deny_is_ignored():
    assert policy_violations({"Statement": [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]}) == ["allows:NotAction"]
    assert policy_violations(doc("s3:PutObject", effect="Deny")) == []
    assert policy_violations({"Statement": "nope"}) == ["unreadable_policy"]
    assert policy_violations({"Statement": [1]}) == ["unreadable_policy"]
    assert policy_violations({}) == ["unreadable_policy"]
    one = {"Statement": {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"}}   # single statement form
    assert policy_violations(one) == ["allows:s3:PutObject"]
    assert policy_violations({"Statement": [{"Effect": "Allow", "Action": "s3:PutObject"}]}) == ["allows:s3:PutObject"]


# ---- AWS's own SecurityAudit policy is trusted by its exact ARN, nothing else is
AWS_SA = "arn:aws:iam::aws:policy/SecurityAudit"
SA_LIKE = doc("ec2:Describe*", "access-analyzer:CheckAccessNotGranted", "config:SelectResourceConfig", "datapipeline:QueryObjects",
              "bedrock:ValidateFlowDefinition", "codedeploy:Batch*", "apigateway:GET", "cloudformation:GetTemplate", "config:Deliver*")


def test_the_aws_managed_security_audit_policy_is_accepted_by_its_arn():
    r = check_read_only(FakeAwsSession([PolicyDoc("SecurityAudit", SA_LIKE, AWS_SA)]))
    assert r.ok and r.violations == () and r.error is None


@pytest.mark.parametrize("pol", [
    PolicyDoc("SecurityAudit", SA_LIKE, "arn:aws:iam::123456789012:policy/SecurityAudit"),   # same name, customer-managed
    PolicyDoc("SecurityAudit", SA_LIKE),                                                     # same name, inline (no ARN)
    PolicyDoc("SecurityAudit", SA_LIKE, "arn:aws:iam::aws:policy/SecurityAuditX"),           # near miss
    PolicyDoc("AdministratorAccess", doc("s3:*"), "arn:aws:iam::aws:policy/AdministratorAccess"),   # another AWS-managed policy
])
def test_only_the_exact_aws_arn_is_trusted(pol):
    r = check_read_only(FakeAwsSession([pol]))
    assert not r.ok and r.violations


@pytest.mark.parametrize("action", ["s3:GetObject", "iam:CreateUser", "kms:Decrypt"])
def test_the_simulation_still_rejects_when_security_audit_is_attached(action):
    r = check_read_only(FakeAwsSession([PolicyDoc("SecurityAudit", SA_LIKE, AWS_SA)], allowed={action}))
    assert not r.ok and f"can:{action}" in r.violations


def test_a_custom_policy_next_to_security_audit_is_still_scanned():
    r = check_read_only(FakeAwsSession([PolicyDoc("SecurityAudit", SA_LIKE, AWS_SA), PolicyDoc("extra", doc("s3:PutObject"))]))
    assert not r.ok and "allows:s3:PutObject" in r.violations


# ---- the combined check
def test_clean_role_is_ok():
    s = FakeAwsSession([PolicyDoc("SecurityAudit", doc("ec2:Describe*", "iam:Get*"))])
    assert check_read_only(s).ok


def test_a_write_policy_is_rejected_even_if_the_simulator_says_no():
    r = check_read_only(FakeAwsSession([PolicyDoc("Admin", doc("s3:*"))]))
    assert not r.ok and r.violations == ("allows:s3:*",)


def test_simulator_catches_what_the_text_check_misses():
    r = check_read_only(FakeAwsSession([PolicyDoc("ok", doc("ec2:Describe*"))], allowed={"s3:PutObject", "iam:CreateUser"}))
    assert not r.ok and r.violations == ("can:iam:CreateUser", "can:s3:PutObject")


def test_every_dangerous_action_is_simulated_and_all_must_be_denied():
    for a in SIMULATED:
        assert not check_read_only(FakeAwsSession([], allowed={a})).ok, a


@pytest.mark.parametrize("reason", ["access_denied", "throttled", "unavailable", "timeout"])
def test_unverifiable_means_rejected_not_accepted(reason):
    r = check_read_only(FakeAwsSession(fail=reason))
    assert not r.ok and r.error == reason and r.violations == ()


def test_a_partial_simulation_answer_is_not_accepted():
    class Partial(FakeAwsSession):
        def simulate(self, actions):
            return {actions[0]: False}
    r = check_read_only(Partial())
    assert not r.ok and r.error == "invalid_response"


# ---- the boto3 implementation, against botocore's stubber (no network)
def factory(stubs):
    made = {}

    def make(service, **kw):
        c = boto3.client(service, region_name="us-east-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="fake",
                         aws_session_token=kw.get("aws_session_token", "t"))
        st = Stubber(c)
        stubs(service, st)
        st.activate()
        made[service] = (c, st)
        return c
    make.made = made
    return make


def assume_ok(st):
    st.add_response("assume_role", {"Credentials": {"AccessKeyId": "AKIAEXAMPLEEXAMPLE", "SecretAccessKey": "s3cr3t-value",
                                                     "SessionToken": "tok", "Expiration": "2030-01-01T00:00:00Z"},
                                    "AssumedRoleUser": {"AssumedRoleId": "AROA:x", "Arn": "arn:aws:sts::1:assumed-role/x/y"}},
                    {"RoleArn": ARN, "RoleSessionName": "it-helpdesk-watchdog", "ExternalId": "ext", "DurationSeconds": 3600})


def test_boto_assume_and_read_policies_and_simulate():
    def stubs(service, st):
        if service == "sts":
            assume_ok(st)
        else:
            st.add_response("list_attached_role_policies", {"AttachedPolicies": [{"PolicyName": "SecurityAudit", "PolicyArn": "arn:aws:iam::aws:policy/SecurityAudit"}]}, {"RoleName": "it-helpdesk-readonly"})
            st.add_response("get_policy", {"Policy": {"DefaultVersionId": "v1"}}, {"PolicyArn": "arn:aws:iam::aws:policy/SecurityAudit"})
            st.add_response("get_policy_version", {"PolicyVersion": {"Document": quote(json.dumps(doc("ec2:Describe*")))}}, {"PolicyArn": "arn:aws:iam::aws:policy/SecurityAudit", "VersionId": "v1"})
            st.add_response("list_role_policies", {"PolicyNames": ["inline"]}, {"RoleName": "it-helpdesk-readonly"})
            st.add_response("get_role_policy", {"RoleName": "r", "PolicyName": "inline", "PolicyDocument": quote(json.dumps(doc("ce:Get*")))}, {"RoleName": "it-helpdesk-readonly", "PolicyName": "inline"})
            st.add_response("simulate_principal_policy", {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": "implicitDeny"} for a in SIMULATED[:100]]},
                            {"PolicySourceArn": ARN, "ActionNames": SIMULATED[:100], "ResourceArns": ["*"]})
    s = BotoConnector(factory(stubs)).assume("123456789012", ARN, "ext")
    pols = s.role_policies()
    assert [p.name for p in pols] == ["SecurityAudit", "inline"]
    assert [p.arn for p in pols] == ["arn:aws:iam::aws:policy/SecurityAudit", ""]      # managed policies carry their ARN, inline ones do not
    assert set(s.simulate(SIMULATED)) == set(SIMULATED)


def test_boto_errors_become_reason_codes_without_aws_text():
    def stubs(service, st):
        st.add_client_error("assume_role", "AccessDenied", "User: arn:aws:iam::999:user/us is not authorized to perform sts:AssumeRole on arn:aws:iam::123:role/secret-name")
    with pytest.raises(AwsError) as e:
        BotoConnector(factory(stubs)).assume("123456789012", ARN, "ext")
    assert e.value.reason == "cannot_assume" and "999" not in str(e.value) and "secret-name" not in repr(e.value)


@pytest.mark.parametrize("code,reason", [("Throttling", "throttled"), ("ServiceUnavailable", "unavailable"), ("Weird", "unavailable")])
def test_boto_error_mapping(code, reason):
    def stubs(service, st):
        st.add_client_error("assume_role", code, "x")
    with pytest.raises(AwsError) as e:
        BotoConnector(factory(stubs)).assume("123456789012", ARN, "ext")
    assert e.value.reason == reason


def test_boto_iam_denied_is_access_denied_and_credentials_do_not_leak():
    def stubs(service, st):
        if service == "sts":
            assume_ok(st)
        else:
            st.add_client_error("list_attached_role_policies", "AccessDenied", "nope s3cr3t-value")
    s = BotoConnector(factory(stubs)).assume("123456789012", ARN, "ext")
    with pytest.raises(AwsError) as e:
        s.role_policies()
    assert e.value.reason == "access_denied" and "s3cr3t" not in repr(e.value) and "s3cr3t" not in repr(s)
