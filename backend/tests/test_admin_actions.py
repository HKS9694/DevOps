import pytest
from sqlalchemy import select

from app import main, provider_factory
from app import models as m
from tests.conftest import hdr, make_tenant
from tests.fake_graph import G_FIN, UID_EMP, FakeGraph
from tests.test_integrations_api import register

G = "cccccccc-0000-0000-0000-000000000001"


@pytest.fixture(autouse=True)
def _groups(provider):
    provider.groups[G] = "Finance"


def adm(key):
    return hdr(key, "admin@A.com")


def add_user(client, key, email, manager=None, name="U"):
    r = client.post("/users", json={"email": email, "name": name, "manager_email": manager},
                    headers={"X-API-Key": key})
    assert r.status_code == 201, r.text


def req(client, key, action_type="add_to_group", target="emp@x.com", group=G, approver=None,
        user="admin@A.com"):
    body = {"action_type": action_type, "target_email": target}
    if group:
        body["group_id"] = group
    if approver:
        body["approver_email"] = approver
    return client.post("/actions", json=body, headers=hdr(key, user))


def decide(client, key, action_id, approve=True, user="boss@x.com"):
    return client.post(f"/actions/{action_id}/decision", json={"approve": approve},
                       headers=hdr(key, user))


# ---- happy paths
def test_add_to_group_requires_approval_then_executes(client, provider, Session):
    key = make_tenant(client, "A")
    r = req(client, key)
    assert r.status_code == 201 and r.json()["approver_email"] == "boss@x.com"
    assert "Finance" in r.json()["summary"]
    assert provider.members == {}  # nothing happens before approval
    with Session() as db:
        n = db.scalars(select(m.Notification)).one()
        assert n.event == "approval_requested" and n.action_id == r.json()["action_id"]
    assert decide(client, key, r.json()["action_id"]).json()["status"] == "done"
    assert provider.members[G] == {"emp@x.com"}


@pytest.mark.parametrize("action,check", [
    ("disable_account", lambda p: p.disabled == {"emp@x.com"}),
    ("enable_account", lambda p: p.disabled == set()),
])
def test_account_actions(client, provider, action, check):
    key = make_tenant(client, "A")
    if action == "enable_account":
        provider.disabled.add("emp@x.com")
    r = req(client, key, action, group=None)
    assert r.status_code == 201
    assert decide(client, key, r.json()["action_id"]).json()["status"] == "done"
    assert check(provider)


def test_remove_from_group(client, provider):
    key = make_tenant(client, "A")
    provider.members[G] = {"emp@x.com"}
    r = req(client, key, "remove_from_group")
    decide(client, key, r.json()["action_id"])
    assert provider.members[G] == set()


def test_reject_executes_nothing_and_escalates(client, provider):
    key = make_tenant(client, "A")
    r = req(client, key)
    assert decide(client, key, r.json()["action_id"], approve=False).json()["status"] == "rejected"
    assert provider.members == {}
    assert client.get("/tickets", headers=adm(key)).json()[0]["status"] == "escalated"


def test_audit_trail(client, provider, Session):
    key = make_tenant(client, "A")
    decide(client, key, req(client, key).json()["action_id"])
    with Session() as db:
        events = {a.event for a in db.scalars(select(m.AuditLog))}
    assert {"ticket.created", "action.requested", "action.approved", "action.executed"} <= events


def test_reset_notification_carries_sspr_url_not_secret(client, Session, provider):
    provider.sspr_url = "https://sspr.corp.example/"
    key = make_tenant(client, "A")
    t = client.post("/tickets", json={"text": "forgot my password"},
                    headers=hdr(key, "emp@x.com")).json()
    decide(client, key, t["approval_action_id"])
    with Session() as db:
        n = db.scalars(select(m.Notification).where(m.Notification.event == "resolved")).one()
        assert n.detail == "https://sspr.corp.example/"


def test_group_action_notification_has_no_detail(client, Session):
    key = make_tenant(client, "A")
    decide(client, key, req(client, key).json()["action_id"])
    with Session() as db:
        n = db.scalars(select(m.Notification).where(m.Notification.event == "resolved")).one()
        assert n.detail is None


# ---- permission failures
def test_only_tenant_admin_can_create_actions(client):
    key = make_tenant(client, "A")
    assert req(client, key, user="emp@x.com").status_code == 403
    assert req(client, key, user="boss@x.com").status_code == 403  # a manager is not an admin
    assert client.post("/actions", json={}, headers={"X-API-Key": "bad", "X-User-Email": "x"}
                       ).status_code == 401


def test_only_tenant_admin_can_list_groups(client):
    key = make_tenant(client, "A")
    r = client.get("/identity/user-groups", params={"email": "emp@x.com"},
                   headers=hdr(key, "emp@x.com"))
    assert r.status_code == 403


def test_requester_target_and_strangers_cannot_approve(client, provider):
    key = make_tenant(client, "A")
    add_user(client, key, "other@x.com")
    aid = req(client, key).json()["action_id"]
    for who in ("admin@A.com", "emp@x.com", "other@x.com"):  # requester, target, stranger
        assert decide(client, key, aid, user=who).status_code == 403
    assert provider.members == {}


# ---- approver rules
def test_no_manager_and_no_named_approver_is_denied_and_audited(client, Session):
    key = make_tenant(client, "A")
    r = req(client, key, target="boss@x.com")  # boss has no manager
    assert r.status_code == 422 and "no approver" in r.json()["detail"]
    with Session() as db:
        assert db.scalars(select(m.ActionRequest)).first() is None
        assert db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.request_denied")).one()


def test_named_approver_must_be_manager_or_admin(client):
    key = make_tenant(client, "A")
    r = req(client, key, target="boss@x.com", approver="emp@x.com")  # neither manager nor admin
    assert r.status_code == 422 and "manager or a tenant admin" in r.json()["detail"]


def test_named_admin_can_approve_when_target_has_no_manager(client, provider, Session):
    key = make_tenant(client, "A")
    add_user(client, key, "admin2@x.com")
    with Session() as db:  # there is no API to mint a second admin, so promote directly
        db.scalar(select(m.User).where(m.User.email == "admin2@x.com")).is_admin = True
        db.commit()
    r = req(client, key, target="boss@x.com", approver="admin2@x.com")
    assert r.status_code == 201 and r.json()["approver_email"] == "admin2@x.com"
    assert decide(client, key, r.json()["action_id"], user="admin2@x.com"
                  ).json()["status"] == "done"
    assert provider.members[G] == {"boss@x.com"}


def test_approver_must_differ_from_requester_and_target(client, Session):
    key = make_tenant(client, "A")
    with Session() as db:  # make the admin emp's manager, so the default approver is the requester
        emp = db.scalar(select(m.User).where(m.User.email == "emp@x.com"))
        adm_u = db.scalar(select(m.User).where(m.User.email == "admin@a.com"))
        emp.manager_id = adm_u.id
        db.commit()
    r = req(client, key)
    assert r.status_code == 422 and "differ" in r.json()["detail"]
    r = req(client, key, approver="emp@x.com")  # the target
    assert r.status_code == 422
    r = req(client, key, approver="admin@A.com")  # the requester
    assert r.status_code == 422


def test_unknown_approver_and_target(client):
    key = make_tenant(client, "A")
    assert req(client, key, approver="ghost@x.com").status_code == 404
    assert req(client, key, target="ghost@x.com").status_code == 404


def test_cannot_disable_admin_or_self(client, Session):
    key = make_tenant(client, "A")
    for target in ("admin@A.com",):
        r = req(client, key, "disable_account", target=target, group=None)
        assert r.status_code == 422 and "admin" in r.json()["detail"]
    with Session() as db:
        assert db.scalars(select(m.ActionRequest)).first() is None


# ---- validation / provider problems
@pytest.mark.parametrize("bad", ["../users", "cccccccc-0000-0000-0000-000000000001/x",
                                 "a b", "x?y=1"])
def test_group_id_with_unsafe_characters_rejected_before_provider(client, bad):
    key = make_tenant(client, "A")
    assert req(client, key, group=bad).status_code == 422


def test_unknown_group_reference_is_not_found(client):
    key = make_tenant(client, "A")
    assert req(client, key, group="not-a-known-group").status_code == 404


def test_real_m365_rejects_non_guid_group(real, Session, graph):
    key, _ = register(real, Session)
    assert real.post("/actions", json={"action_type": "add_to_group",
                                       "target_email": "emp@x.com", "group_id": "not-a-guid"},
                     headers=adm(key)).status_code == 422
    assert graph.graph_requests() == []  # rejected before any Graph call


def test_group_required_and_unsupported_types(client):
    key = make_tenant(client, "A")
    assert req(client, key, group=None).status_code == 422
    assert req(client, key, "password_reset", group=None).status_code == 422
    assert req(client, key, "delete_everything", group=None).status_code == 422


def test_unknown_group_creates_nothing(client, Session):
    key = make_tenant(client, "A")
    r = req(client, key, group="cccccccc-0000-0000-0000-0000000000ff")
    assert r.status_code == 404
    with Session() as db:
        assert db.scalars(select(m.ActionRequest)).first() is None
        assert db.scalars(select(m.Ticket)).first() is None


def test_provider_down_at_request_time(client, provider, Session):
    key = make_tenant(client, "A")
    provider.fail = True
    assert req(client, key).status_code == 502
    with Session() as db:
        assert db.scalars(select(m.ActionRequest)).first() is None


def test_provider_failure_at_execution_fails_and_escalates(client, provider):
    key = make_tenant(client, "A")
    aid = req(client, key).json()["action_id"]
    provider.fail = True  # provider goes down between request and approval
    assert decide(client, key, aid).json()["status"] == "failed"
    assert client.get("/tickets", headers=adm(key)).json()[0]["status"] == "escalated"
    assert provider.members == {}


def test_expired_admin_action(client, provider, Session):
    from datetime import timedelta
    key = make_tenant(client, "A")
    aid = req(client, key).json()["action_id"]
    with Session() as db:
        db.get(m.ActionRequest, aid).expires_at = m.now() - timedelta(minutes=1)
        db.commit()
    assert decide(client, key, aid).status_code == 410 and provider.members == {}


def test_list_user_groups(client, provider):
    key = make_tenant(client, "A")
    provider.members[G] = {"emp@x.com"}
    r = client.get("/identity/user-groups", params={"email": "emp@x.com"}, headers=adm(key))
    assert r.json() == [{"id": G, "name": "Finance"}]
    assert client.get("/identity/user-groups", params={"email": "ghost@x.com"},
                      headers=adm(key)).status_code == 404


# ---- tenant isolation
def test_tenant_isolation(client, provider, Session):
    ka = make_tenant(client, "A")
    kb = make_tenant(client, "B")
    aid = req(client, ka).json()["action_id"]
    # B's admin cannot target A's users... (emp@x.com exists in both tenants: use A-only user)
    add_user(client, ka, "only-a@x.com")
    r = client.post("/actions", json={"action_type": "disable_account",
                                      "target_email": "only-a@x.com"}, headers=hdr(kb, "admin@B.com"))
    assert r.status_code == 404
    # ... name A's users as approver ...
    add_user(client, ka, "approver-a@x.com")
    r = req(client, kb, approver="approver-a@x.com", user="admin@B.com")
    assert r.status_code == 404
    # ... read A's user's groups ...
    r = client.get("/identity/user-groups", params={"email": "only-a@x.com"},
                   headers=hdr(kb, "admin@B.com"))
    assert r.status_code == 404
    # ... or decide A's action, even as a same-named approver
    assert decide(client, kb, aid, user="boss@x.com").status_code == 404
    assert provider.members == {}
    # and A's own approval still works
    assert decide(client, ka, aid).json()["status"] == "done"


# ---- end to end through the real M365 provider + fake Graph
@pytest.fixture()
def graph(monkeypatch):
    g = FakeGraph()
    monkeypatch.setattr(provider_factory, "HTTP_CLIENT_FACTORY", g.client)
    return g


@pytest.fixture()
def real(client):
    main.app.dependency_overrides.pop(main.get_provider_factory, None)
    return client


def test_real_provider_group_add_only_writes_after_approval(real, Session, graph):
    key, _ = register(real, Session)
    r = real.post("/actions", json={"action_type": "add_to_group", "target_email": "emp@x.com",
                                    "group_id": G_FIN}, headers=adm(key))
    assert r.status_code == 201, r.text
    assert {q.method for q in graph.graph_requests()} == {"GET"}  # only the group lookup
    assert UID_EMP not in graph.members[G_FIN]
    assert decide(real, key, r.json()["action_id"]).json()["status"] == "done"
    assert UID_EMP in graph.members[G_FIN]


def test_real_provider_disable_and_graph_403(real, Session, graph):
    key, _ = register(real, Session)
    r = real.post("/actions", json={"action_type": "disable_account",
                                    "target_email": "emp@x.com"}, headers=adm(key))
    graph.force["PATCH /users/"] = 403
    assert decide(real, key, r.json()["action_id"]).json()["status"] == "failed"
    assert graph.users[UID_EMP]["accountEnabled"] is True
    assert real.get("/tickets", headers=adm(key)).json()[0]["status"] == "escalated"
    with Session() as db:
        assert "graph_403" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "action.failed")).one().detail


def test_no_integration_cannot_even_request_group_action(real):
    key = make_tenant(real, "A")
    r = real.post("/actions", json={"action_type": "add_to_group", "target_email": "emp@x.com",
                                    "group_id": G}, headers=adm(key))
    assert r.status_code == 409


def test_fake_provider_is_not_the_default():
    from app.deps import get_provider_factory
    assert get_provider_factory().__name__ == "provider_for_tenant"
