"""Owner console API: who may call it, what it may return (whitelist, never content), and that every change is audited."""
import time

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from tests.conftest import ADMIN, make_tenant, tenant_id_of
from tests.oidc_helpers import FakeJwks, bearer, make_token, verifier

OWNER = "owner@esyshapes.example"
FRESH = lambda: int(time.time())  # noqa: E731


@pytest.fixture(autouse=True)
def owners(monkeypatch):
    monkeypatch.setenv("OWNER_EMAILS", OWNER)


@pytest.fixture()
def idp(client):
    v = verifier(FakeJwks())
    main.app.dependency_overrides[deps.get_oidc] = lambda: v
    return v


def otok(**kw):
    kw.setdefault("email", OWNER)
    kw.setdefault("roles", ["platform-owner"])
    kw.setdefault("auth_time", FRESH())
    return bearer(make_token(sub="owner-1", name="Owner", **kw))


def seed(client, Session):
    key = make_tenant(client, "acme")
    tid = tenant_id_of(Session, "acme")
    with Session() as db:
        u = db.scalar(select(m.User).where(m.User.tenant_id == tid, m.User.email == "emp@x.com"))
        db.add(m.Ticket(tenant_id=tid, requester_id=u.id, text="MY PASSWORD IS hunter2 SECRET-TICKET", category="x", status="open"))
        db.add(m.SecurityFinding(tenant_id=tid, module="cloud", severity="high", title="SECRET-FINDING-TITLE", dedupe_key="k1"))
        db.add(m.AwsConnection(tenant_id=tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/SECRET-ROLE",
                               external_id_enc="enc", status="rejected", reason="assume_role_denied some free text"))
        db.commit()
    return key, tid


# --- who may call it -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("who", ["none", "employee", "admin", "staff", "role_no_allowlist", "allowlist_no_role", "unverified",
                                 "api_key", "admin_token"])
def test_everyone_but_the_owner_is_refused(client, Session, idp, who):
    key, tid = seed(client, Session)
    client.put("/admin/staff/agent@it.example/tenants", json={"tenant_ids": [tid]}, headers=ADMIN)
    h = {
        "none": {},
        "employee": bearer(make_token(email="emp@x.com", roles=[])),
        "admin": bearer(make_token(email="admin@acme.com", roles=[])),
        "staff": bearer(make_token(email="agent@it.example", roles=["it-staff"])),
        "role_no_allowlist": bearer(make_token(email="stranger@x.com", roles=["platform-owner"])),
        "allowlist_no_role": bearer(make_token(email=OWNER, roles=[])),
        "unverified": bearer(make_token(email=OWNER, roles=["platform-owner"], email_verified=False)),
        "api_key": {"X-API-Key": key, "X-User-Email": "admin@acme.com"},
        "admin_token": ADMIN,
    }[who]
    for path in ("/owner/overview", "/owner/companies", f"/owner/companies/{tid}", "/owner/enquiries", "/owner/audit"):
        assert client.get(path, headers=h).status_code in (401, 403), (who, path)


def test_the_owner_can_read_and_me_says_owner(client, Session, idp):
    seed(client, Session)
    assert client.get("/owner/overview", headers=otok()).status_code == 200
    me = client.get("/me", headers=otok()).json()
    assert me["kind"] == "owner" and me["email"] == OWNER


def test_an_owner_token_is_refused_by_company_endpoints(client, Session, idp):
    seed(client, Session)
    for path in ("/actions/pending", "/security/plan", "/security/findings"):
        assert client.get(path, headers=otok()).status_code == 403, path


def test_changes_need_a_recent_sign_in(client, Session, idp):
    _, tid = seed(client, Session)
    stale = bearer(make_token(email=OWNER, roles=["platform-owner"], auth_time=int(time.time()) - 86400))
    none = bearer(make_token(email=OWNER, roles=["platform-owner"]))
    for h in (stale, none):
        r = client.put(f"/owner/companies/{tid}/plan", json={"plan": "pro"}, headers=h)
        assert r.status_code == 401 and "reauth_required" in r.text
    assert client.get("/owner/overview", headers=stale).status_code == 200     # reading needs no fresh sign-in


# --- what it returns -------------------------------------------------------------------------------------------------------
def test_responses_never_contain_company_content_or_secrets(client, Session, idp):
    key, tid = seed(client, Session)
    texts = [client.get(p, headers=otok()).text for p in ("/owner/overview", "/owner/companies", f"/owner/companies/{tid}", "/owner/audit")]
    blob = " ".join(texts)
    for forbidden in ("hunter2", "SECRET-TICKET", "SECRET-FINDING-TITLE", "SECRET-ROLE", "123456789012", "emp@x.com", "boss@x.com",
                      key, "api_key", "api_key_hash", "external_id", "secret_enc", "free text"):
        assert forbidden not in blob, forbidden


def test_company_detail_has_the_support_fields(client, Session, idp):
    _, tid = seed(client, Session)
    d = client.get(f"/owner/companies/{tid}", headers=otok()).json()
    assert d["name"] == "acme" and d["status"] == "active" and d["users"] == 3 and d["admins"] == 1
    assert d["contact"]["email"] == "admin@acme.com"
    assert d["open_findings"]["high"] == 1 and d["tickets_30d"] == 1
    assert d["cloud_connections"] == [{"provider": "aws", "status": "rejected", "reason": "assume_role_denied"}]


def test_companies_search_filter_and_paging(client, Session, idp):
    make_tenant(client, "alpha")
    make_tenant(client, "beta")
    assert [c["name"] for c in client.get("/owner/companies?q=alp", headers=otok()).json()["items"]] == ["alpha"]
    assert client.get("/owner/companies?limit=1", headers=otok()).json()["total"] == 2
    assert client.get("/owner/companies?status=suspended", headers=otok()).json()["total"] == 0


# --- changes ---------------------------------------------------------------------------------------------------------------
def test_onboarding_creates_company_and_admin_and_returns_no_key(client, Session, idp):
    r = client.post("/owner/companies", json={"name": "Newco", "admin_email": "Boss@Newco.com", "plan": "starter"}, headers=otok())
    assert r.status_code == 201, r.text
    assert "api_key" not in r.text
    d = r.json()
    assert d["plan"] == "starter" and d["contact"]["email"] == "boss@newco.com" and d["admins"] == 1
    with Session() as db:
        acts = db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == d["id"])).all()
        assert {a.event for a in acts} == {"tenant.created", "user.created"} and all(a.actor == f"owner:{OWNER}" for a in acts)


def test_onboarding_validation(client, Session, idp):
    assert client.post("/owner/companies", json={"name": "X1", "admin_email": "nope"}, headers=otok()).status_code == 422
    assert client.post("/owner/companies", json={"name": "Xy", "admin_email": "a@b.co", "plan": "gold"}, headers=otok()).status_code == 422
    assert client.post("/owner/companies", json={"name": "Xy", "admin_email": "a@b.co", "extra": 1}, headers=otok()).status_code == 422


def test_plan_and_module_changes_are_audited(client, Session, idp):
    _, tid = seed(client, Session)
    assert client.put(f"/owner/companies/{tid}/plan", json={"plan": "pro"}, headers=otok()).json()["plan"] == "pro"
    assert client.put(f"/owner/companies/{tid}/plan", json={"plan": "gold"}, headers=otok()).status_code == 422
    r = client.put(f"/owner/companies/{tid}/modules", json={"module": "leaks", "enabled": True}, headers=otok())
    assert r.status_code == 200 and "leaks" in r.json()["modules"]
    assert client.put(f"/owner/companies/{tid}/modules", json={"module": "keys", "enabled": True}, headers=otok()).status_code == 422
    assert client.put("/owner/companies/9999/plan", json={"plan": "pro"}, headers=otok()).status_code == 404
    with Session() as db:
        ev = {a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == tid, m.AuditLog.actor.like("owner:%")))}
    assert {"tenant.plan_changed", "tenant.module_on"} <= ev


def test_suspend_blocks_the_company_and_resume_restores_it(client, Session, idp):
    key, tid = seed(client, Session)
    assert client.get("/actions/pending", headers={"X-API-Key": key, "X-User-Email": "admin@acme.com"}).status_code == 200
    assert client.post(f"/owner/companies/{tid}/suspend", json={"reason": "x"}, headers=otok()).status_code == 422   # reason too short
    r = client.post(f"/owner/companies/{tid}/suspend", json={"reason": "unpaid invoice"}, headers=otok())
    assert r.json()["status"] == "suspended" and r.json()["suspended_reason"] == "unpaid invoice"
    blocked = client.get("/actions/pending", headers={"X-API-Key": key, "X-User-Email": "admin@acme.com"})
    assert blocked.status_code == 403 and "account_suspended" in blocked.text
    r = client.post(f"/owner/companies/{tid}/resume", json={"reason": "paid"}, headers=otok())
    assert r.json()["status"] == "active"
    assert client.get("/actions/pending", headers={"X-API-Key": key, "X-User-Email": "admin@acme.com"}).status_code == 200
    with Session() as db:
        ev = [a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == tid, m.AuditLog.actor.like("owner:%")).order_by(m.AuditLog.id))]
    assert ev == ["tenant.suspended", "tenant.resumed"]


def test_owner_audit_lists_only_owner_actions(client, Session, idp):
    _, tid = seed(client, Session)
    client.put(f"/owner/companies/{tid}/plan", json={"plan": "pro"}, headers=otok())
    items = client.get("/owner/audit", headers=otok()).json()["items"]
    assert items and all(i["actor"] == f"owner:{OWNER}" for i in items)


def test_enquiries_list_and_mark_handled_without_the_ip_hash(client, Session, idp):
    with Session() as db:
        db.add(m.Enquiry(kind="demo", name="Pat", email="pat@x.com", company="Co", message="hello", consent_version="v1", ip_hash="HASH123"))
        db.commit()
    r = client.get("/owner/enquiries", headers=otok())
    assert r.json()["items"][0]["email"] == "pat@x.com" and "HASH123" not in r.text
    eid = r.json()["items"][0]["id"]
    assert client.post(f"/owner/enquiries/{eid}/handled", headers=otok()).json()["status"] == "handled"
    assert client.get("/owner/enquiries?status=new", headers=otok()).json()["items"] == []
    assert client.post("/owner/enquiries/999/handled", headers=otok()).status_code == 404


def test_company_isolation_each_summary_counts_only_its_own_rows(client, Session, idp):
    _, a = seed(client, Session)
    make_tenant(client, "bravo")
    b = tenant_id_of(Session, "bravo")
    da = client.get(f"/owner/companies/{a}", headers=otok()).json()
    db_ = client.get(f"/owner/companies/{b}", headers=otok()).json()
    assert da["tickets_30d"] == 1 and db_["tickets_30d"] == 0 and db_["open_findings"]["high"] == 0 and db_["cloud_connections"] == []
