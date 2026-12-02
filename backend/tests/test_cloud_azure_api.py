import logging

import pytest
from sqlalchemy import select

from app import crypto, deps, main
from app import models as m
from app.cloud.azure import READER, SECURITY_READER, AzureConfig, FakeAzureArm, RoleDef
from app.integrations import ProviderError
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

SUB = "11111111-1111-1111-1111-111111111111"
SUB2 = "22222222-2222-2222-2222-222222222222"
DIR = "33333333-3333-3333-3333-333333333333"
APP = "44444444-4444-4444-4444-444444444444"
CONTRIB = "b24988ac-6180-42a0-ab88-20f7382dd24c"
SECRET = "client-secret-value-that-must-never-leak"
BODY = {"directory_id": DIR, "client_id": APP, "client_secret": SECRET, "subscription_ids": [SUB]}


class Rig:
    def __init__(self, client, Session):
        self.client, self.Session = client, Session
        self.arm = FakeAzureArm(assignments={SUB: [READER, SECURITY_READER], SUB2: [READER]},
                                roles={CONTRIB: RoleDef("Contributor", actions=("*",))})
        self.configs: list[AzureConfig] = []
        self.build_error: str | None = None
        main.app.dependency_overrides[deps.get_azure_arm_factory] = lambda: self.factory

    def factory(self, cfg):
        self.configs.append(cfg)
        if self.build_error:
            raise ProviderError(self.build_error)
        return self.arm

    def env(self, name="A", enable=True):
        key = make_tenant(self.client, name)
        tid = tenant_id_of(self.Session, name)
        if enable:
            self.client.put(f"/admin/tenants/{tid}/watchdog", json={"enabled": True}, headers=ADMIN)
        e = type("E", (), {})()
        e.tid, e.admin, e.emp = tid, hdr(key, f"admin@{name}.com"), hdr(key, "emp@x.com")
        return e


@pytest.fixture()
def rig(client, Session):
    return Rig(client, Session)


def put(rig, e, **kw):
    return rig.client.put("/security/cloud/azure", json=BODY | kw, headers=e.admin)


def test_connect_verify_and_the_secret_is_encrypted_and_never_returned(rig):
    e = rig.env()
    assert rig.client.get("/security/cloud/azure", headers=e.admin).json() == {"connected": False}
    r = put(rig, e)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pending" and body["has_secret"] is True and body["subscription_ids"] == [SUB]
    assert SECRET not in r.text and "client_secret" not in body
    with rig.Session() as db:
        row = db.scalar(select(m.CloudConnection))
        assert row.secret_enc != SECRET and crypto.decrypt(row.secret_enc) == SECRET
    v = rig.client.post("/security/cloud/azure/verify", headers=e.admin).json()
    assert v["ok"] is True and v["status"] == "connected" and v["reasons"] == [] and v["last_checked_at"]
    assert rig.configs[-1].client_secret == SECRET                                          # the client got it, only in memory
    assert SECRET not in rig.client.get("/security/cloud/azure", headers=e.admin).text


def test_a_role_that_can_write_is_rejected_with_the_reason(rig):
    e = rig.env()
    rig.arm.assignments[SUB] = [READER, CONTRIB]
    put(rig, e)
    v = rig.client.post("/security/cloud/azure/verify", headers=e.admin).json()
    assert v["ok"] is False and v["status"] == "rejected" and v["reasons"] == ["allows:*"]


@pytest.mark.parametrize("reason", ["azure_403:AuthorizationFailed", "timeout", "throttled", "auth_failed"])
def test_an_azure_failure_is_an_error_status_with_a_reason_code(rig, reason):
    e = rig.env()
    put(rig, e)
    rig.arm.fail = reason
    v = rig.client.post("/security/cloud/azure/verify", headers=e.admin).json()
    assert v["ok"] is False and v["status"] == "error" and v["reasons"] == [reason]


def test_an_unreadable_config_or_stored_secret_is_an_error_not_a_crash(rig):
    e = rig.env()
    put(rig, e)
    rig.build_error = "invalid_config:client_id"
    v = rig.client.post("/security/cloud/azure/verify", headers=e.admin).json()
    assert v["status"] == "error" and v["reasons"] == ["invalid_config:client_id"]
    rig.build_error = None
    with rig.Session() as db:
        db.scalar(select(m.CloudConnection)).secret_enc = "not-encrypted-with-our-key"
        db.commit()
    with rig.Session() as db:
        db.scalar(select(m.CloudConnection)).last_checked_at = None
        db.commit()
    v = rig.client.post("/security/cloud/azure/verify", headers=e.admin).json()
    assert v["status"] == "error" and v["reasons"] == ["unreadable_config"]


def test_verify_is_rate_limited_and_needs_a_connection(rig):
    e = rig.env()
    assert rig.client.post("/security/cloud/azure/verify", headers=e.admin).status_code == 404
    put(rig, e)
    assert rig.client.post("/security/cloud/azure/verify", headers=e.admin).status_code == 200
    assert rig.client.post("/security/cloud/azure/verify", headers=e.admin).status_code == 429


@pytest.mark.parametrize("patch,fragment", [
    ({"directory_id": "not a guid"}, "directory"),
    ({"client_id": "nope"}, "client"),
    ({"subscription_ids": []}, "subscription"),
    ({"subscription_ids": ["x"]}, "subscription"),
    ({"client_secret": ""}, "client secret"),
    ({"client_secret": None}, "client secret"),
])
def test_bad_input_is_refused_with_a_plain_message_and_nothing_is_stored(rig, patch, fragment):
    e = rig.env()
    r = put(rig, e, **patch)
    assert r.status_code == 422 and fragment in str(r.json()["detail"])
    with rig.Session() as db:
        assert db.scalars(select(m.CloudConnection)).all() == []


def test_more_than_five_subscriptions_and_unknown_fields_are_refused(rig):
    e = rig.env()
    assert put(rig, e, subscription_ids=[f"{i:08d}-1111-1111-1111-111111111111" for i in range(6)]).status_code == 422
    assert put(rig, e, tenant_id=2).status_code == 422


def test_updating_without_a_secret_keeps_the_stored_one_and_a_change_resets_the_status(rig):
    e = rig.env()
    put(rig, e)
    rig.client.post("/security/cloud/azure/verify", headers=e.admin)
    r = put(rig, e, client_secret=None, subscription_ids=[SUB, SUB2])
    assert r.status_code == 200 and r.json()["status"] == "pending" and r.json()["subscription_ids"] == [SUB, SUB2]
    with rig.Session() as db:
        assert crypto.decrypt(db.scalar(select(m.CloudConnection)).secret_enc) == SECRET
    r = put(rig, e, client_secret="a-new-secret-value")
    assert r.json()["status"] == "pending"
    with rig.Session() as db:
        assert crypto.decrypt(db.scalar(select(m.CloudConnection)).secret_enc) == "a-new-secret-value"


def test_disconnect_deletes_the_connection_and_its_asset(rig):
    e = rig.env()
    put(rig, e)
    rig.client.post("/security/cloud/azure/verify", headers=e.admin)
    with rig.Session() as db:
        assert [a.type for a in db.scalars(select(m.VerifiedAsset))] == ["azure_subscription"]
    assert rig.client.delete("/security/cloud/azure", headers=e.admin).json() == {"deleted": True}
    assert rig.client.get("/security/cloud/azure", headers=e.admin).json() == {"connected": False}
    assert rig.client.delete("/security/cloud/azure", headers=e.admin).status_code == 404
    with rig.Session() as db:
        assert db.scalars(select(m.VerifiedAsset)).all() == [] and db.scalars(select(m.CloudConnection)).all() == []


def test_every_change_is_audited_and_no_secret_is_in_any_audit_row_or_log(rig, caplog):
    caplog.set_level(logging.DEBUG)
    e = rig.env()
    put(rig, e)
    rig.client.post("/security/cloud/azure/verify", headers=e.admin)
    put(rig, e, client_secret="another-secret-value-xyz")
    rig.client.delete("/security/cloud/azure", headers=e.admin)
    with rig.Session() as db:
        rows = db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == e.tid).order_by(m.AuditLog.id)).all()
    events = [a.event for a in rows]
    for want in ("azure.connection_added", "azure.verified", "azure.secret_replaced", "azure.connection_changed", "azure.connection_removed"):
        assert want in events, want
    blob = " ".join(f"{a.actor} {a.event} {a.entity} {a.detail}" for a in rows) + caplog.text
    for secret in (SECRET, "another-secret-value-xyz"):
        assert secret not in blob


# ---- permissions
def test_employees_and_a_module_that_is_off_are_refused_on_every_endpoint(rig):
    e, off = rig.env("A"), rig.env("B", enable=False)
    calls = [("get", None), ("put", BODY), ("post", None), ("delete", None)]
    for verb, body in calls:
        path = "/security/cloud/azure" + ("/verify" if verb == "post" else "")
        kw = {"json": body} if body else {}
        assert getattr(rig.client, verb)(path, headers=e.emp, **kw).status_code == 403, (verb, "employee")
        assert getattr(rig.client, verb)(path, headers=off.admin, **kw).status_code == 403, (verb, "module off")
        assert getattr(rig.client, verb)(path, **kw).status_code in (401, 403, 422), (verb, "anonymous")


# ---- tenant isolation
def test_one_company_never_sees_or_changes_anothers_connection(rig):
    a, b = rig.env("A"), rig.env("B")
    put(rig, a)
    rig.client.put("/security/cloud/azure", json=BODY | {"subscription_ids": [SUB2], "client_secret": "b-secret-value"}, headers=b.admin)
    ga = rig.client.get("/security/cloud/azure", headers=a.admin).json()
    gb = rig.client.get("/security/cloud/azure", headers=b.admin).json()
    assert ga["subscription_ids"] == [SUB] and gb["subscription_ids"] == [SUB2]
    rig.client.delete("/security/cloud/azure", headers=a.admin)
    assert rig.client.get("/security/cloud/azure", headers=b.admin).json()["subscription_ids"] == [SUB2]
    with rig.Session() as db:
        assert [c.tenant_id for c in db.scalars(select(m.CloudConnection))] == [b.tid]


# ---- findings list shows the provider and filters by it; savings never mix currencies
def add_finding(Session, tid, provider, ref, check, resource, cur="USD", cents=None, cat="security"):
    with Session() as db:
        db.add(m.WatchdogFinding(tenant_id=tid, provider=provider, account_ref=ref, check_id=check, resource=resource, region="r",
                                 severity="high", category=cat, currency=cur, est_monthly_saving_cents=cents))
        db.commit()


def connect_both(Session, tid, azure=True, aws=True):
    with Session() as db:
        if aws:
            db.add(m.AwsConnection(tenant_id=tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/r", external_id_enc="x"))
        if azure:
            db.add(m.CloudConnection(tenant_id=tid, provider="azure", tenant_ref=DIR, client_id=APP, secret_enc="x", account_refs=SUB))
        db.commit()


def test_findings_carry_provider_account_and_currency_and_can_be_filtered(rig):
    e, other = rig.env("A"), rig.env("B")
    connect_both(rig.Session, e.tid)
    connect_both(rig.Session, other.tid, aws=False)
    add_finding(rig.Session, e.tid, "aws", "123456789012", "c1", "r1")
    add_finding(rig.Session, e.tid, "azure", SUB, "c2", "r1")
    add_finding(rig.Session, other.tid, "azure", SUB2, "c3", "r9")
    allf = rig.client.get("/security/aws/findings", headers=e.admin).json()
    assert {(f["provider"], f["account_ref"]) for f in allf} == {("aws", "123456789012"), ("azure", SUB)}
    only = rig.client.get("/security/aws/findings?provider=azure", headers=e.admin).json()
    assert [f["account_ref"] for f in only] == [SUB]
    assert rig.client.get("/security/aws/findings?provider=oracle", headers=e.admin).status_code == 422
    assert rig.client.get("/security/aws/findings?provider=azure", headers=other.admin).json()[0]["account_ref"] == SUB2


def test_summary_never_adds_savings_in_different_currencies(rig):
    e = rig.env()
    connect_both(rig.Session, e.tid)
    add_finding(rig.Session, e.tid, "aws", "1", "cost_a", "v1", "USD", 800, "cost")
    add_finding(rig.Session, e.tid, "azure", SUB, "cost_b", "d1", "GBP", 1200, "cost")
    add_finding(rig.Session, e.tid, "azure", SUB, "cost_c", "d2", "GBP", 300, "cost")
    s = rig.client.get("/security/aws/summary", headers=e.admin).json()
    assert s["est_monthly_saving_cents"] == 800                                             # US dollars only
    assert s["savings_by_currency"] == {"USD": 800, "GBP": 1500}
    assert s["open_by_provider"] == {"aws": 1, "azure": 2}


# ---- "Scan now" covers Azure too
class Q:
    def __init__(self):
        self.jobs = []

    def enqueue(self, func, *args):
        self.jobs.append((func.__name__, *args))
        return "x"


def test_an_azure_only_company_can_start_a_scan_even_where_this_deployment_has_no_aws_identity(rig):
    e = rig.env()
    put(rig, e)
    q = Q()
    main.app.dependency_overrides[deps.get_queue] = lambda: q
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: None
    r = rig.client.post("/security/aws/scan", headers=e.admin)
    assert r.status_code == 202 and q.jobs == [("run_watchdog_scan", e.tid)]
    with rig.Session() as db:
        db.add(m.AwsConnection(tenant_id=e.tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/r", external_id_enc="x"))
        db.commit()
    assert rig.client.post("/security/aws/scan", headers=e.admin).status_code == 202           # Azure can still be scanned


def test_an_aws_only_company_still_gets_503_when_this_deployment_cannot_scan_aws(rig):
    e = rig.env()
    with rig.Session() as db:
        db.add(m.AwsConnection(tenant_id=e.tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/r", external_id_enc="x"))
        db.commit()
    main.app.dependency_overrides[deps.get_queue] = lambda: Q()
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: None
    assert rig.client.post("/security/aws/scan", headers=e.admin).status_code == 503


def test_a_disconnected_clouds_old_findings_are_no_longer_shown_or_counted(rig):
    e = rig.env()
    connect_both(rig.Session, e.tid)
    add_finding(rig.Session, e.tid, "aws", "123456789012", "c1", "r1")
    add_finding(rig.Session, e.tid, "azure", SUB, "c2", "r1", "GBP", 500, "cost")
    assert {f["provider"] for f in rig.client.get("/security/aws/findings", headers=e.admin).json()} == {"aws", "azure"}
    rig.client.delete("/security/cloud/azure", headers=e.admin)
    assert {f["provider"] for f in rig.client.get("/security/aws/findings", headers=e.admin).json()} == {"aws"}
    s = rig.client.get("/security/aws/summary", headers=e.admin).json()
    assert s["open_by_provider"] == {"aws": 1} and s["savings_by_currency"] == {}
    assert rig.client.get("/security/aws/findings?provider=azure", headers=e.admin).json() == []
