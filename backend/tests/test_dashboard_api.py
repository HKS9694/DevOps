import time
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from tests.conftest import ADMIN, hdr, make_tenant, register_workspace, tenant_id_of
from tests.oidc_helpers import FakeJwks, bearer, make_token, verifier

G = "cccccccc-0000-0000-0000-000000000001"


@pytest.fixture(autouse=True)
def idp(client):
    v = verifier(FakeJwks())
    main.app.dependency_overrides[deps.get_oidc] = lambda: v


def tok(sub, email, name="U", **kw):
    return make_token(sub=sub, email=email, name=name, **kw)


def staff(client, Session, *tenants, email="agent@it.example"):
    ids = [tenant_id_of(Session, t) for t in tenants]
    client.put(f"/admin/staff/{email}/tenants", json={"tenant_ids": ids}, headers=ADMIN)
    return make_token(sub="staff-1", email=email, name="Agent", roles=["it-staff"])


def post(client, key, text, user="emp@x.com"):
    r = client.post("/tickets", json={"text": text}, headers=hdr(key, user))
    assert r.status_code == 201
    return r.json()


def two_tenants(client):
    """A and B each with admin@<T>.com / boss@x.com / emp@x.com; use API keys for setup."""
    return make_tenant(client, "A"), make_tenant(client, "B")


# ---- /tickets: filters, paging, visibility
def seed(client, key):
    post(client, key, "laptop screen flickers")        # hardware / open
    post(client, key, "install excel please")          # software / open
    post(client, key, "forgot my password")            # password_reset / waiting_approval
    post(client, key, "Thing 100% broken_now")         # other / escalated


def ids(r):
    return [t["id"] for t in r.json()]


def test_filters_paging_and_total_count(client):
    key, _ = two_tenants(client)
    seed(client, key)
    h = hdr(key, "admin@A.com")
    r = client.get("/tickets", headers=h)
    assert len(r.json()) == 4 and r.headers["X-Total-Count"] == "4"
    assert [t["status"] for t in client.get("/tickets", params={"status": "escalated"},
                                            headers=h).json()] == ["escalated"]
    assert [t["category"] for t in client.get("/tickets", params={"category": "software"},
                                              headers=h).json()] == ["software"]
    assert len(client.get("/tickets", params={"q": "LAPTOP"}, headers=h).json()) == 1  # case-insens.
    page = client.get("/tickets", params={"limit": 2, "offset": 1, "order": "desc"}, headers=h)
    assert ids(page) == [3, 2] and page.headers["X-Total-Count"] == "4"
    assert client.get("/tickets", params={"status": "open", "category": "hardware"},
                      headers=h).headers["X-Total-Count"] == "1"


def test_search_treats_wildcards_literally(client):
    key, _ = two_tenants(client)
    seed(client, key)
    h = hdr(key, "admin@A.com")
    assert len(client.get("/tickets", params={"q": "100%"}, headers=h).json()) == 1
    assert client.get("/tickets", params={"q": "%"}, headers=h).headers["X-Total-Count"] == "1"
    assert client.get("/tickets", params={"q": "_"}, headers=h).headers["X-Total-Count"] == "1"
    assert client.get("/tickets", params={"q": "zzz"}, headers=h).json() == []


@pytest.mark.parametrize("params", [{"status": "bogus"}, {"category": "bogus"}, {"limit": 0},
                                    {"limit": 101}, {"offset": -1}, {"order": "sideways"},
                                    {"q": "x" * 101}])
def test_bad_list_parameters_are_rejected(client, params):
    key, _ = two_tenants(client)
    assert client.get("/tickets", params=params, headers=hdr(key, "admin@A.com")).status_code == 422


def test_requester_name_only_for_admins_and_own_tickets_only(client):
    key, _ = two_tenants(client)
    client.post("/users", json={"email": "bob@x.com", "name": "Bob"}, headers={"X-API-Key": key})
    post(client, key, "laptop screen flickers")
    post(client, key, "install excel", user="bob@x.com")
    admin = client.get("/tickets", headers=hdr(key, "admin@A.com")).json()
    assert {t["requester_name"] for t in admin} == {"Emp", "Bob"}
    own = client.get("/tickets", headers=hdr(key, "emp@x.com")).json()
    assert len(own) == 1 and "requester_name" not in own[0]


def test_ticket_list_isolation_between_tenants_for_bearer_users(client):
    ka, kb = two_tenants(client)
    client.post("/users", json={"email": "a@a.example", "name": "A"}, headers={"X-API-Key": ka})
    client.post("/users", json={"email": "b@b.example", "name": "B"}, headers={"X-API-Key": kb})
    post(client, ka, "laptop A", user="a@a.example")
    post(client, kb, "laptop B", user="b@b.example")
    mine = client.get("/tickets", headers=bearer(tok("sa", "a@a.example"))).json()
    assert [t["text"] for t in mine] == ["laptop A"]


# ---- /tickets/{id}
def test_detail_for_requester_hides_staff_only_material(client, Session):
    key, _ = two_tenants(client)
    t = post(client, key, "forgot my password")
    with Session() as db:
        row = db.get(m.Ticket, t["id"])
        row.ai_summary, row.ai_suggested_reply = "AI summary", "AI reply"
        db.commit()
    own = client.get(f"/tickets/{t['id']}", headers=hdr(key, "emp@x.com")).json()
    assert own["text"] == "forgot my password" and own["status"] == "waiting_approval"
    assert own["approvals"][0]["approver_name"] == "Boss" and own["approvals"][0]["status"] == "pending"
    for hidden in ("audit", "ai_summary", "ai_suggested_reply", "resolution_note", "qa",
                   "requester_email"):
        assert hidden not in own
    assert own["requester_name"] is None


def test_detail_for_admin_has_audit_trail_ai_text_and_qa(client, Session):
    key, _ = two_tenants(client)
    t = post(client, key, "forgot my password")
    client.post(f"/actions/{t['approval_action_id']}/decision", json={"approve": True},
                headers=hdr(key, "boss@x.com"))
    client.post("/admin/qa/run", headers=ADMIN)
    with Session() as db:
        row = db.get(m.Ticket, t["id"])
        row.ai_summary = "AI summary"
        db.commit()
    d = client.get(f"/tickets/{t['id']}", headers=hdr(key, "admin@A.com")).json()
    events = [a["event"] for a in d["audit"]]
    assert events[:2] == ["ticket.created", "action.requested"]
    assert {"action.approved", "action.executed", "qa.scored"} <= set(events)
    assert d["ai_summary"] == "AI summary" and d["requester_email"] == "emp@x.com"
    assert d["qa"]["method"] == "rules" and d["status"] == "resolved"
    assert all(set(a) == {"at", "actor", "event", "detail"} for a in d["audit"])


def test_detail_visibility_and_isolation(client):
    ka, kb = two_tenants(client)
    client.post("/users", json={"email": "bob@x.com", "name": "Bob"}, headers={"X-API-Key": ka})
    t = post(client, ka, "laptop screen flickers")
    url = f"/tickets/{t['id']}"
    assert client.get(url, headers=hdr(ka, "bob@x.com")).status_code == 404      # coworker
    assert client.get(url, headers=hdr(ka, "boss@x.com")).status_code == 404     # even a manager
    assert client.get(url, headers=hdr(kb, "admin@B.com")).status_code == 404    # other tenant
    assert client.get(url, headers=hdr(kb, "emp@x.com")).status_code == 404     # same email, B
    assert client.get("/tickets/9999", headers=hdr(ka, "admin@A.com")).status_code == 404
    assert client.get(url, headers=hdr(ka, "emp@x.com")).status_code == 200


def test_audit_trail_includes_only_this_tickets_events(client):
    key, _ = two_tenants(client)
    t1, t2 = post(client, key, "forgot my password"), post(client, key, "laptop broken")
    d = client.get(f"/tickets/{t2['id']}", headers=hdr(key, "admin@A.com")).json()
    assert [a["event"] for a in d["audit"]] == ["ticket.created"]
    assert client.get(f"/tickets/{t1['id']}", headers=hdr(key, "admin@A.com")
                      ).json()["audit"][0]["event"] == "ticket.created"


# ---- /actions/pending
def test_pending_approvals_are_mine_only(client, Session, provider):
    key, _ = two_tenants(client)
    provider.groups[G] = "Finance"
    post(client, key, "forgot my password")
    client.post("/actions", json={"action_type": "add_to_group", "target_email": "emp@x.com",
                                  "group_id": G}, headers=hdr(key, "admin@A.com"))
    boss = client.get("/actions/pending", headers=hdr(key, "boss@x.com")).json()
    assert [a["action_type"] for a in boss] == ["password_reset", "add_to_group"]
    assert boss[0]["requester_name"] == "Emp" and boss[1]["group_name"] == "Finance"
    assert boss[1]["target_name"] == "Emp" and boss[0]["ticket_text"] == "forgot my password"
    for who in ("emp@x.com", "admin@A.com"):
        assert client.get("/actions/pending", headers=hdr(key, who)).json() == []


def test_pending_hides_decided_expired_and_other_tenants(client, Session, provider):
    ka, kb = two_tenants(client)
    t1, t2 = post(client, ka, "forgot my password"), post(client, ka, "forgot my password")
    post(client, kb, "forgot my password")
    client.post(f"/actions/{t1['approval_action_id']}/decision", json={"approve": False},
                headers=hdr(ka, "boss@x.com"))
    with Session() as db:
        db.get(m.ActionRequest, t2["approval_action_id"]).expires_at = m.now() - timedelta(minutes=1)
        db.commit()
    assert client.get("/actions/pending", headers=hdr(ka, "boss@x.com")).json() == []
    assert len(client.get("/actions/pending", headers=hdr(kb, "boss@x.com")).json()) == 1


def test_pending_works_for_bearer_and_not_for_staff(client, Session):
    key, _ = two_tenants(client)
    post(client, key, "forgot my password")
    assert len(client.get("/actions/pending", headers=bearer(tok("sb", "boss@x.com"))).json()) == 1
    s = staff(client, Session, "A", "B")
    assert client.get("/actions/pending",
                      headers=bearer(s, tenant_id_of(Session, "A"))).status_code == 403


# ---- /tenant/settings
def test_settings_for_admin_never_expose_credentials(client, Session):
    key, _ = two_tenants(client)
    tid = tenant_id_of(Session, "A")
    register_workspace(client, tid, "T_A", token="xoxb-super-secret")
    client.put(f"/admin/tenants/{tid}/integrations/m365", headers=ADMIN, json={
        "directory_id": "11111111-1111-1111-1111-111111111111",
        "client_id": "22222222-2222-2222-2222-222222222222", "client_secret": "s3cr3t-value"})
    client.put(f"/admin/tenants/{tid}/ai", json={"enabled": True}, headers=ADMIN)
    r = client.get("/tenant/settings", headers=hdr(key, "admin@A.com"))
    assert r.json() == {"tenant": {"id": tid, "name": "A"},
                        "integrations": [{"provider": "m365", "connected": True}],
                        "slack_connected": True, "ai_enabled": True, "can_rotate_key": True}
    for secret in ("xoxb-super-secret", "s3cr3t-value", "22222222"):
        assert secret not in r.text


def test_settings_permissions_and_isolation(client, Session):
    ka, kb = two_tenants(client)
    register_workspace(client, tenant_id_of(Session, "A"), "T_A")
    assert client.get("/tenant/settings", headers=hdr(ka, "emp@x.com")).status_code == 403
    assert client.get("/tenant/settings", headers=hdr(ka, "boss@x.com")).status_code == 403
    b = client.get("/tenant/settings", headers=hdr(kb, "admin@B.com")).json()
    assert b["slack_connected"] is False and b["integrations"] == [] and b["tenant"]["name"] == "B"


# ---- staff access
def test_staff_reads_assigned_tenant_only(client, Session):
    ka, kb = two_tenants(client)
    post(client, ka, "laptop A")
    post(client, kb, "laptop B")
    s = staff(client, Session, "A")
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    r = client.get("/tickets", headers=bearer(s, ta))
    assert [t["text"] for t in r.json()] == ["laptop A"] and "requester_name" in r.json()[0]
    assert client.get("/qa/summary", headers=bearer(s, ta)).status_code == 200
    assert client.get("/tenant/settings", headers=bearer(s, ta)).json()["can_rotate_key"] is False
    for path in ("/tickets", "/qa/summary", "/tenant/settings", "/tickets/2"):
        assert client.get(path, headers=bearer(s, tb)).status_code == 403, path
    assert client.get("/tickets", headers=bearer(s)).status_code == 400            # no tenant chosen
    assert client.get("/tickets", headers=bearer(s, "abc")).status_code == 400
    assert client.get("/tickets", headers=bearer(s, 9999)).status_code == 403      # unknown tenant
    with Session() as db:
        denied = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "staff.access_denied")).all()
        assert {d.tenant_id for d in denied} == {tb} and "agent@it.example" in denied[0].actor


def test_unassigned_staff_get_nothing_and_client_users_cannot_pick_a_tenant(client, Session):
    ka, kb = two_tenants(client)
    post(client, ka, "laptop A")
    s = staff(client, Session)                      # no assignments
    assert client.get("/tickets", headers=bearer(s, tenant_id_of(Session, "A"))
                      ).status_code == 403
    # a client user's X-Tenant-Id header is ignored: they stay in their own tenant
    u = tok("sb", "admin@B.com")
    r = client.get("/tickets", headers=bearer(u, tenant_id_of(Session, "A")))
    assert r.status_code == 200 and r.json() == []


def test_staff_detail_is_audited_and_includes_internal_material(client, Session):
    ka, _ = two_tenants(client)
    t = post(client, ka, "laptop A")
    s = staff(client, Session, "A")
    ta = tenant_id_of(Session, "A")
    d = client.get(f"/tickets/{t['id']}", headers=bearer(s, ta)).json()
    assert "audit" in d and d["requester_email"] == "emp@x.com"
    with Session() as db:
        viewed = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "staff.viewed_ticket")).one()
        assert viewed.actor == "staff:agent@it.example" and viewed.entity_id == t["id"]
    # the detail of a ticket in another tenant is never reachable, even with a valid assignment
    kb = tenant_id_of(Session, "B")
    client.put("/admin/staff/agent@it.example/tenants", json={"tenant_ids": [ta, kb]}, headers=ADMIN)
    assert client.get(f"/tickets/{t['id']}", headers=bearer(s, kb)).status_code == 404


def test_staff_can_resolve_but_actions_are_attributed_to_them(client, Session):
    ka, kb = two_tenants(client)
    t = post(client, ka, "laptop A")
    s = staff(client, Session, "A")
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    client.put("/admin/staff/agent@it.example/tenants", json={"tenant_ids": [ta, tb]}, headers=ADMIN)
    # assigned to B too, but this ticket belongs to A: selecting B must not reach it
    assert client.post(f"/tickets/{t['id']}/resolve", json={}, headers=bearer(s, tb)).status_code == 404
    r = client.post(f"/tickets/{t['id']}/resolve", json={"resolution_note": "Replaced cable"},
                    headers=bearer(s, ta))
    assert r.status_code == 200 and r.json()["status"] == "resolved"
    with Session() as db:
        ev = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "ticket.resolved")).one()
        assert ev.actor == "staff:agent@it.example" and ev.tenant_id == ta


# ---- API key rotation needs a recent login
def test_rotation_requires_recent_authentication_for_bearer_logins(client, Session):
    key, _ = two_tenants(client)
    now = int(time.time())
    admin = lambda **kw: tok("sa", "admin@A.com", **kw)  # noqa: E731
    stale = client.post("/tenant/api-key/rotate", headers=bearer(admin(auth_time=now - 3600)))
    assert stale.status_code == 401 and stale.json() == {"detail": "reauth_required"}
    assert client.post("/tenant/api-key/rotate", headers=bearer(admin())).status_code == 401  # no auth_time
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 200   # key untouched
    ok = client.post("/tenant/api-key/rotate", headers=bearer(admin(auth_time=now - 30)))
    assert ok.status_code == 200 and ok.headers["Cache-Control"] == "no-store"
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 401   # old key dead
    assert client.get("/me", headers=hdr(ok.json()["api_key"], "admin@A.com")).status_code == 200


def test_rotation_permissions_for_bearer_users_and_staff(client, Session):
    key, _ = two_tenants(client)
    now = int(time.time())
    assert client.post("/tenant/api-key/rotate", headers=bearer(
        tok("se", "emp@x.com", auth_time=now))).status_code == 403
    staff(client, Session, "A")
    assert client.post("/tenant/api-key/rotate", headers=bearer(
        make_token(sub="staff-1", email="agent@it.example", roles=["it-staff"], auth_time=now),
        tenant_id_of(Session, "A"))).status_code == 403
    assert client.get("/me", headers=hdr(key, "admin@A.com")).status_code == 200


def test_every_api_response_is_marked_no_store(client):
    key, _ = two_tenants(client)
    for r in (client.get("/me", headers=hdr(key, "emp@x.com")), client.get("/me")):
        assert r.headers["Cache-Control"] == "no-store"
