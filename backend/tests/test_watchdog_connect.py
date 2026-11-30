import pytest
from sqlalchemy import select

from app import crypto, deps, main
from app import models as m
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

ACCT = "123456789012"
ARN = f"arn:aws:iam::{ACCT}:role/it-helpdesk-readonly"
OK = [PolicyDoc("SecurityAudit", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "iam:Get*"], "Resource": "*"}]})]


class Env:
    def __init__(self, client, Session, name="A", enable=True):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            r = client.put(f"/admin/tenants/{self.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
            assert r.status_code == 200
        self.admin = hdr(self.key, f"admin@{name}.com")
        self.emp = hdr(self.key, "emp@x.com")

    def connect(self, arn=ARN, acct=ACCT):
        return self.client.put("/security/aws", json={"account_id": acct, "role_arn": arn}, headers=self.admin)


@pytest.fixture()
def aws():
    a = FakeAwsConnector()
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: a
    return a


@pytest.fixture()
def env(client, Session, aws, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    return Env(client, Session)


def rows(Session, model):
    with Session() as db:
        return db.scalars(select(model)).all()


def test_connect_returns_setup_details_and_stores_the_external_id_encrypted(env, client, Session):
    r = env.connect().json()
    assert r["connected"] is False and r["status"] == "pending" and r["role_arn"] == ARN
    assert r["trust_account_id"] == "999999999999" and len(r["external_id"]) >= 40
    (c,) = rows(Session, m.AwsConnection)
    assert r["external_id"] not in c.external_id_enc and crypto.decrypt(c.external_id_enc) == r["external_id"]
    assert client.get("/security/aws", headers=env.admin).json()["external_id"] == r["external_id"]
    assert [a.event for a in rows(Session, m.AuditLog)].count("aws.connection_added") == 1


def test_the_external_id_is_stable_across_changes_and_unique_per_tenant(env, client, Session):
    first = env.connect().json()["external_id"]
    other = f"arn:aws:iam::{ACCT}:role/other"
    again = env.connect(other).json()
    assert again["external_id"] == first and again["status"] == "pending" and again["role_arn"] == other
    b = Env(client, Session, "B")
    assert b.connect().json()["external_id"] != first


@pytest.mark.parametrize("acct,arn", [
    ("123", ARN), (ACCT, "arn:aws:iam::999999999999:role/x"), (ACCT, f"arn:aws:iam::{ACCT}:user/bob"),
    (ACCT, "not an arn"), (ACCT, f"arn:aws:iam::{ACCT}:role/x\n"),
])
def test_bad_input_is_rejected(env, acct, arn):
    assert env.connect(arn, acct).status_code == 422
    assert rows(env.Session, m.AwsConnection) == []


def test_extra_fields_are_rejected(env, client):
    r = client.put("/security/aws", json={"account_id": ACCT, "role_arn": ARN, "external_id": "mine"}, headers=env.admin)
    assert r.status_code == 422


def test_verify_marks_a_read_only_role_connected(env, client, aws, Session):
    aws.sessions[ARN] = FakeAwsSession(OK)
    ext = env.connect().json()["external_id"]
    aws.external_ids[ARN] = ext
    r = client.post("/security/aws/verify", headers=env.admin).json()
    assert r["ok"] is True and r["connected"] is True and r["reasons"] == []
    assert aws.calls == [(ARN, ext)]
    assert [a.event for a in rows(Session, m.AuditLog)].count("aws.verified") == 1


def test_a_write_capable_role_is_rejected_and_says_why(env, client, aws):
    aws.sessions[ARN] = FakeAwsSession([PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})])
    env.connect()
    r = client.post("/security/aws/verify", headers=env.admin).json()
    assert r["ok"] is False and r["status"] == "rejected" and r["reasons"] == ["allows:s3:*"]


def test_wrong_external_id_or_missing_role_cannot_be_assumed(env, client, aws):
    aws.sessions[ARN] = FakeAwsSession(OK)
    env.connect()
    aws.external_ids[ARN] = "something-else"
    r = client.post("/security/aws/verify", headers=env.admin).json()
    assert r["status"] == "error" and r["reasons"] == ["cannot_assume"]


@pytest.mark.parametrize("reason", ["throttled", "unavailable", "timeout", "access_denied"])
def test_aws_failures_are_reason_codes_not_crashes(env, client, aws, reason):
    aws.fail = reason
    env.connect()
    r = client.post("/security/aws/verify", headers=env.admin)
    assert r.status_code == 200 and r.json()["status"] == "error" and r.json()["reasons"] == [reason]


def test_verify_is_throttled_and_a_later_check_catches_a_widened_role(env, client, aws, Session):
    aws.sessions[ARN] = FakeAwsSession(OK)
    env.connect()
    assert client.post("/security/aws/verify", headers=env.admin).json()["connected"] is True
    assert client.post("/security/aws/verify", headers=env.admin).status_code == 429
    with Session() as db:
        c = db.scalars(select(m.AwsConnection)).one()
        c.last_checked_at = m.now().replace(year=2020)
        db.commit()
    aws.sessions[ARN].allowed.add("iam:CreateUser")                # the customer widened the role
    assert client.post("/security/aws/verify", headers=env.admin).json()["status"] == "rejected"


def test_verify_without_a_configured_connector_or_connection(env, client):
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: None
    env.connect()
    assert client.post("/security/aws/verify", headers=env.admin).status_code == 503


def test_verify_without_a_connection_is_404(env, client):
    assert client.post("/security/aws/verify", headers=env.admin).status_code == 404
    assert client.delete("/security/aws", headers=env.admin).status_code == 404


def test_disconnect_removes_the_record_and_is_audited(env, client, Session):
    env.connect()
    assert client.delete("/security/aws", headers=env.admin).json() == {"deleted": True}
    assert rows(Session, m.AwsConnection) == []
    assert client.get("/security/aws", headers=env.admin).json()["connected"] is False
    assert "aws.connection_removed" in [a.event for a in rows(Session, m.AuditLog)]


def test_permissions_employees_and_module_off_are_refused(env, client, Session, aws):
    env.connect()
    for call in (lambda h: client.get("/security/aws", headers=h),
                 lambda h: client.put("/security/aws", json={"account_id": ACCT, "role_arn": ARN}, headers=h),
                 lambda h: client.post("/security/aws/verify", headers=h),
                 lambda h: client.delete("/security/aws", headers=h)):
        assert call(env.emp).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)
    off = Env(client, Session, "B", enable=False)
    assert off.connect().status_code == 403
    assert rows(Session, m.AwsConnection)[0].tenant_id == env.tid


def test_tenants_cannot_see_or_touch_each_others_connection(env, client, Session, aws):
    env.connect()
    other = Env(client, Session, "B")
    assert client.get("/security/aws", headers=other.admin).json()["connected"] is False
    assert client.post("/security/aws/verify", headers=other.admin).status_code == 404
    assert client.delete("/security/aws", headers=other.admin).status_code == 404
    assert len(rows(Session, m.AwsConnection)) == 1
    other.connect(f"arn:aws:iam::{ACCT}:role/b")                  # same account in two tenants is allowed, rows stay separate
    assert {c.tenant_id for c in rows(Session, m.AwsConnection)} == {env.tid, other.tid}
    assert client.get("/security/aws", headers=env.admin).json()["role_arn"] == ARN


def test_admin_switch_needs_the_token_and_is_audited(env, client, Session):
    assert client.put(f"/admin/tenants/{env.tid}/watchdog", json={"enabled": False}).status_code == 401
    assert client.put("/admin/tenants/9999/watchdog", json={"enabled": True}, headers=ADMIN).status_code == 404
    client.put(f"/admin/tenants/{env.tid}/watchdog", json={"enabled": False}, headers=ADMIN)
    assert client.get("/security/aws", headers=env.admin).status_code == 403
    assert "tenant.watchdog_disabled" in [a.event for a in rows(Session, m.AuditLog)]


def test_no_credentials_or_aws_text_end_up_in_storage(env, client, aws, Session):
    aws.sessions[ARN] = FakeAwsSession([PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})])
    ext = env.connect().json()["external_id"]
    client.post("/security/aws/verify", headers=env.admin)
    blob = " ".join(f"{a.event} {a.detail}" for a in rows(Session, m.AuditLog))
    assert ext not in blob
