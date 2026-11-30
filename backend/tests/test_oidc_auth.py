import logging

import httpx
import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.oidc import AuthError, HttpJwks
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.oidc_helpers import (
    AUD,
    ISS,
    KID,
    OTHER_PEM,
    PUB_PEM,
    FakeJwks,
    bearer,
    forged_hs256_token,
    forged_none_token,
    jwk,
    make_token,
    verifier,
)


@pytest.fixture()
def idp(client):
    """Install a verifier with a fake JWKS for the app."""
    jwks = FakeJwks()
    v = verifier(jwks)
    main.app.dependency_overrides[deps.get_oidc] = lambda: v
    return jwks


def me(client, token, **kw):
    return client.get("/me", headers=bearer(token, **kw))


# ---- valid login and identity linking
def test_valid_token_logs_in_and_links_identity(client, Session, idp):
    make_tenant(client, "A")
    r = me(client, make_token())
    assert r.status_code == 200
    body = r.json()
    assert (body["kind"], body["email"], body["is_admin"], body["tenant"]["name"]) == (
        "user", "emp@x.com", False, "A")
    with Session() as db:
        ident = db.scalars(select(m.UserIdentity)).one()
        assert (ident.issuer, ident.subject) == (ISS, "sub-emp")
        assert db.scalars(select(m.AuditLog).where(m.AuditLog.event == "auth.identity_linked")).one()


def test_identity_is_bound_to_subject_not_to_email(client, Session, idp):
    make_tenant(client, "A")
    assert me(client, make_token()).status_code == 200
    # the IdP now reports a different (even unverified) email for the same subject: still emp
    r = me(client, make_token(email="someone.else@x.com", email_verified=False))
    assert r.status_code == 200 and r.json()["email"] == "emp@x.com"


def test_second_idp_account_cannot_take_over_an_already_linked_user(client, Session, idp):
    make_tenant(client, "A")
    assert me(client, make_token(sub="original")).status_code == 200
    r = me(client, make_token(sub="attacker"))     # same verified email, different subject
    assert r.status_code == 403 and r.json() == {"detail": "access_denied"}
    with Session() as db:
        assert len(db.scalars(select(m.UserIdentity)).all()) == 1
        assert "already_linked" in db.scalars(select(m.AuditLog).where(
            m.AuditLog.event == "auth.link_denied")).one().detail


def test_unverified_unknown_and_ambiguous_emails_are_denied(client, Session, idp):
    make_tenant(client, "A")
    make_tenant(client, "B")  # emp@x.com now exists in two tenants
    assert me(client, make_token(sub="s1", email="nobody@x.com")).status_code == 403
    assert me(client, make_token(sub="s2", email_verified=False, email="boss@x.com")
              ).status_code == 403
    r = me(client, make_token(sub="s3", email="emp@x.com"))   # ambiguous across tenants
    assert r.status_code == 403 and r.json() == {"detail": "access_denied"}  # no detail leaked
    with Session() as db:
        assert db.scalars(select(m.UserIdentity)).all() == []
        denied = db.scalars(select(m.AuditLog).where(m.AuditLog.event == "auth.link_denied")).all()
        assert sorted(d.tenant_id for d in denied) == [tenant_id_of(Session, "A"),
                                                       tenant_id_of(Session, "B")]


def test_email_verified_must_be_the_boolean_true(client, Session, idp):
    make_tenant(client, "A")
    assert me(client, make_token(email_verified="true")).status_code == 403


# ---- token verification
@pytest.mark.parametrize("kw", [
    dict(exp_in=-120), dict(iss="https://evil.example/realms/it"), dict(aud="other-api"),
    dict(nbf_in=3600), dict(key=OTHER_PEM), dict(kid="unknown-kid"), dict(kid=None),
])
def test_bad_tokens_are_rejected(client, Session, idp, kw):
    make_tenant(client, "A")
    r = me(client, make_token(**kw))
    assert r.status_code == 401 and r.json() == {"detail": "invalid_token"}
    with Session() as db:
        assert db.scalars(select(m.UserIdentity)).all() == []


def test_alg_none_is_rejected(client, idp):
    make_tenant(client, "A")
    assert me(client, forged_none_token()).status_code == 401


def test_hs256_signed_with_the_public_key_is_rejected(client, idp):
    make_tenant(client, "A")  # classic algorithm-confusion attack
    assert me(client, forged_hs256_token()).status_code == 401
    with pytest.raises(Exception):  # and PyJWT itself refuses to build such a token
        make_token(key=PUB_PEM.decode(), alg="HS256")


def test_tampered_payload_and_garbage_are_rejected(client, idp):
    make_tenant(client, "A")
    h, p, s = make_token().split(".")
    assert me(client, f"{h}.{p[:-4]}AAAA.{s}").status_code == 401
    for junk in ("not-a-jwt", "a.b.c", "x" * 9000):
        assert me(client, junk).status_code == 401


def test_missing_required_claims_are_rejected(client, idp):
    import jwt as pyjwt

    from tests.oidc_helpers import PRIV_PEM
    make_tenant(client, "A")
    token = pyjwt.encode({"iss": ISS, "aud": AUD, "email": "emp@x.com", "email_verified": True},
                         PRIV_PEM, algorithm="RS256", headers={"kid": KID})  # no exp, no sub
    assert me(client, token).status_code == 401


def test_jwks_outage_fails_closed(client, idp):
    make_tenant(client, "A")
    idp.fail = True
    r = me(client, make_token())
    assert r.status_code == 503 and r.json() == {"detail": "jwks_unavailable"}


def test_bearer_not_configured_fails_closed(client):
    make_tenant(client, "A")
    main.app.dependency_overrides[deps.get_oidc] = lambda: None
    assert me(client, make_token()).status_code == 401


def test_cannot_send_api_key_and_bearer_together(client, idp):
    key = make_tenant(client, "A")
    r = client.get("/me", headers={**bearer(make_token()), "X-API-Key": key})
    assert r.status_code == 400
    assert client.get("/me", headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/me").status_code == 401


def test_api_key_scheme_still_works_and_me_reports_it(client, idp):
    key = make_tenant(client, "A")
    r = client.get("/me", headers=hdr(key, "admin@A.com"))
    assert r.json()["is_admin"] is True and r.json()["tenant"]["name"] == "A"


def test_token_is_never_logged(client, idp):
    make_tenant(client, "A")
    stream = []

    class H(logging.Handler):
        def emit(self, record):
            stream.append(self.format(record))

    h = H()
    logging.getLogger().addHandler(h)
    try:
        good, bad = make_token(), make_token(aud="nope")
        me(client, good)
        me(client, bad)
    finally:
        logging.getLogger().removeHandler(h)
    out = "\n".join(stream)
    assert stream and good not in out and bad not in out and "Bearer" not in out


# ---- existing endpoints work for bearer users, with the same rules
def test_bearer_user_can_use_existing_endpoints_with_same_permissions(client, Session, idp, provider):
    key = make_tenant(client, "A")
    emp, boss = make_token(sub="s-emp"), make_token(sub="s-boss", email="boss@x.com", name="Boss")
    t = client.post("/tickets", json={"text": "forgot my password"}, headers=bearer(emp)).json()
    assert t["status"] == "waiting_approval"
    own = client.get("/tickets", headers=bearer(emp)).json()
    assert [x["id"] for x in own] == [t["id"]]
    aid = t["approval_action_id"]
    assert client.post(f"/actions/{aid}/decision", json={"approve": True},
                       headers=bearer(emp)).status_code == 403          # self-approval
    assert client.post(f"/actions/{aid}/decision", json={"approve": True},
                       headers=bearer(boss)).json()["status"] == "done"
    assert provider.sent == ["emp@x.com"] and key


def test_bearer_users_stay_inside_their_tenant(client, Session, idp):
    ka = make_tenant(client, "A")
    client.post("/users", json={"email": "only-a@x.com", "name": "A"}, headers={"X-API-Key": ka})
    kb = make_tenant(client, "B")
    client.post("/users", json={"email": "only-b@x.com", "name": "B"}, headers={"X-API-Key": kb})
    client.post("/tickets", json={"text": "laptop broken"},
                headers=bearer(make_token(sub="a", email="only-a@x.com")))
    tb = client.get("/tickets", headers=bearer(make_token(sub="b", email="only-b@x.com")))
    assert tb.json() == []


# ---- staff
def staff_token(email="agent@it.example", roles=("it-staff",), sub="staff-1"):
    return make_token(sub=sub, email=email, name="Agent", roles=list(roles))


def test_staff_me_lists_assigned_tenants_and_is_not_a_tenant_user(client, Session, idp):
    make_tenant(client, "A")
    make_tenant(client, "B")
    ta = tenant_id_of(Session, "A")
    assert client.put("/admin/staff/Agent@it.example/tenants", json={"tenant_ids": [ta]},
                      headers=ADMIN).status_code == 200
    r = me(client, staff_token())
    assert r.json() == {"kind": "staff", "email": "agent@it.example", "name": "Agent",
                        "tenants": [{"id": ta, "name": "A"}]}
    with Session() as db:
        assert db.scalars(select(m.UserIdentity)).all() == []   # staff never become client users


def test_staff_without_assignments_see_nothing(client, idp):
    make_tenant(client, "A")
    assert me(client, staff_token()).json()["tenants"] == []


def test_staff_cannot_use_client_endpoints(client, Session, idp):
    make_tenant(client, "A")
    ta = tenant_id_of(Session, "A")
    client.put("/admin/staff/agent@it.example/tenants", json={"tenant_ids": [ta]}, headers=ADMIN)
    t = staff_token()
    for method, path, body in [("post", "/tickets", {"text": "x"}),
                               ("get", "/actions/pending", None),
                               ("post", "/tenant/api-key/rotate", None),
                               ("post", "/actions", {"action_type": "disable_account",
                                                     "target_email": "emp@x.com"}),
                               ("post", "/actions/1/decision", {"approve": True})]:
        r = getattr(client, method)(path, headers=bearer(t, ta), **({"json": body} if body else {}))
        assert r.status_code == 403, path


def test_staff_role_wins_even_if_the_email_matches_a_client_user(client, Session, idp):
    make_tenant(client, "A")
    r = client.post("/tickets", json={"text": "x"},
                    headers=bearer(staff_token(email="emp@x.com")))
    assert r.status_code == 403
    with Session() as db:
        assert db.scalars(select(m.UserIdentity)).all() == []


def test_staff_with_unverified_email_is_denied(client, idp):
    make_tenant(client, "A")
    t = make_token(sub="s", email="agent@it.example", roles=["it-staff"], email_verified=False)
    assert me(client, t).status_code == 403


def test_custom_roles_claim_and_role_name(client, idp):
    make_tenant(client, "A")
    main.app.dependency_overrides[deps.get_oidc] = lambda: verifier(
        idp, roles_claim="roles", staff_role="helpdesk")
    t = make_token(sub="s", email="agent@it.example", roles=["helpdesk"], roles_claim="roles")
    assert me(client, t).json()["kind"] == "staff"
    plain = make_token(sub="s2", email="agent2@it.example", roles=["it-staff"])  # default claim
    assert me(client, plain).status_code == 403   # not staff, and not a known user


# ---- staff assignment admin endpoint
def test_assignment_endpoint_needs_admin_token_and_valid_tenants(client, Session):
    make_tenant(client, "A")
    ta = tenant_id_of(Session, "A")
    url = "/admin/staff/agent@it.example/tenants"
    assert client.put(url, json={"tenant_ids": [ta]}).status_code == 401
    assert client.get(url).status_code == 401
    assert client.put(url, json={"tenant_ids": [999]}, headers=ADMIN).status_code == 404
    with Session() as db:
        assert db.scalars(select(m.StaffAssignment)).all() == []


def test_assignment_replace_semantics_and_audit(client, Session):
    make_tenant(client, "A")
    make_tenant(client, "B")
    ta, tb = tenant_id_of(Session, "A"), tenant_id_of(Session, "B")
    url = "/admin/staff/Agent@IT.example/tenants"
    assert client.put(url, json={"tenant_ids": [ta, tb]}, headers=ADMIN).json()["tenant_ids"] == [ta, tb]
    client.put(url, json={"tenant_ids": [tb]}, headers=ADMIN)
    assert client.get(url, headers=ADMIN).json() == {"email": "agent@it.example",
                                                     "tenant_ids": [tb]}
    with Session() as db:
        events = [(a.tenant_id, a.event) for a in db.scalars(select(m.AuditLog))
                  if a.event.startswith("staff.")]
        assert (ta, "staff.assigned") in events and (ta, "staff.unassigned") in events
        assert events.count((tb, "staff.assigned")) == 1


# ---- JWKS client
def jwks_client(handler, clock):
    return HttpJwks("https://idp.example/certs", httpx.Client(transport=httpx.MockTransport(handler)),
                    clock=lambda: clock[0])


def test_jwks_is_cached_and_unknown_kid_refetch_is_rate_limited():
    calls, now = [], [1000.0]

    def h(req):
        calls.append(str(req.url))
        return httpx.Response(200, json={"keys": [jwk("a"), {"kty": "oct", "kid": "sym"}]})
    j = jwks_client(h, now)
    for _ in range(5):
        assert j.key_for("a")["kid"] == "a"
    assert len(calls) == 1
    assert j.key_for("sym") is None                 # non-RSA keys are never used
    now[0] += 1
    assert j.key_for("rotated") is None             # too soon to refetch
    assert len(calls) == 1
    now[0] += 40
    assert j.key_for("rotated") is None             # now allowed once
    assert len(calls) == 2
    assert calls == ["https://idp.example/certs"] * 2   # URL is configuration only


def test_jwks_picks_up_rotated_keys_and_expires_the_cache():
    state = {"keys": [jwk("old")]}
    now = [0.0]
    j = jwks_client(lambda r: httpx.Response(200, json={"keys": state["keys"]}), now)
    assert j.key_for("old")
    state["keys"] = [jwk("new")]
    now[0] += 31
    assert j.key_for("new") and j.key_for("old") is None
    now[0] += 700   # TTL: revoked keys stop being trusted
    state["keys"] = []
    assert j.key_for("new") is None


@pytest.mark.parametrize("handler", [
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(200, text="not json"),
    lambda r: httpx.Response(200, json={"nope": 1}),
    lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")),
])
def test_jwks_failures_are_503(handler):
    with pytest.raises(AuthError) as e:
        jwks_client(handler, [0.0]).key_for("a")
    assert e.value.status == 503
