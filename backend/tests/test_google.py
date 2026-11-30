import pytest

from app.google import (
    SCOPE_SECURITY,
    SCOPE_WRITE_MEMBERS,
    SCOPE_WRITE_USERS,
    SCOPES_READ,
    GoogleConfig,
    GoogleProvider,
)
from app.integrations import ProviderError
from tests.fake_google import (
    ADMIN,
    EC_PEM,
    G_FIN,
    G_HR,
    KEY_PEM,
    SA,
    UID_BOSS,
    UID_EMP,
    UID_ROOT,
    FakeGoogle,
)


def make(fake=None, **kw):
    fake = fake or FakeGoogle()
    sleeps = []
    clock = kw.pop("clock", None)
    extra = {"clock": clock} if clock else {}
    p = GoogleProvider(GoogleConfig(SA, KEY_PEM, ADMIN), client=fake.client(),
                       sleep=sleeps.append, **extra)
    return p, fake, sleeps


def reason(e) -> str:
    return str(e.value)


# ---- auth / least privilege
def test_jwt_is_signed_and_reads_use_only_readonly_scopes():
    p, g, _ = make()
    p.get_group(G_FIN)  # fake verifies RS256 signature and claims (iss, sub, aud, exp)
    assert len(g.issued) == 1
    assert all(s.endswith(".readonly") for s in g.issued[0])


def test_write_scope_requested_only_for_writes_and_only_the_needed_one():
    p, g, _ = make()
    p.add_user_to_group("emp@x.com", G_FIN)
    write_tokens = [s for s in g.issued if not all(x.endswith(".readonly") for x in s)]
    assert write_tokens == [{SCOPE_WRITE_MEMBERS}]  # not the user-write scope
    p.disable_user("emp@x.com")
    assert {SCOPE_WRITE_USERS} in g.issued


def test_password_reset_never_requests_a_write_scope():
    p, g, _ = make()
    assert p.begin_password_reset("emp@x.com").url == "https://accounts.google.com/signin/recovery"
    assert all(s.endswith(".readonly") for scopes in g.issued for s in scopes)
    assert {r.method for r in g.google_requests()} == {"GET"}


def test_tokens_cached_per_scope_set_and_refreshed_on_expiry():
    now = [0.0]
    p, g, _ = make(clock=lambda: now[0])
    p.get_group(G_FIN)
    p.get_group(G_HR)
    assert len(g.issued) == 1
    p.add_user_to_group("emp@x.com", G_FIN)
    assert len(g.issued) == 2  # separate token for the write scope
    now[0] = 10_000
    p.get_group(G_FIN)
    assert len(g.issued) == 3


def test_revoked_token_is_refreshed_once():
    p, g, _ = make()
    p.get_group(G_FIN)
    g.revoke_next_token = True
    assert p.get_group(G_FIN).name == "Finance"
    assert len(g.issued) == 2


@pytest.mark.parametrize("status,code,expected", [
    (400, "invalid_grant", "auth_failed:invalid_grant"),
    (401, "unauthorized_client", "auth_failed:unauthorized_client"),
    (400, "invalid_scope", "auth_failed:invalid_scope"),
    (500, "something_weird", "auth_failed"),
])
def test_token_errors_map_to_safe_codes_without_leaking_key(status, code, expected):
    p, g, _ = make()
    g.token_error = (status, code)
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == expected and KEY_PEM[:30] not in reason(e)


def test_scopes_not_authorized_in_admin_console():
    p, g, _ = make()
    g.granted = set(SCOPES_READ.split())  # customer forgot to authorize write scopes
    p.get_group(G_FIN)
    with pytest.raises(ProviderError) as e:
        p.disable_user("emp@x.com")
    assert reason(e) == "auth_failed:unauthorized_client"


def test_token_timeout_and_unreachable():
    p, g, _ = make()
    g.raise_on = "timeout"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "auth_timeout"
    g.raise_on = "connect"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "auth_unreachable"


def test_only_fixed_google_hosts_are_contacted():
    p, g, _ = make()
    p.begin_password_reset("emp@x.com")
    p.add_user_to_group("emp@x.com", G_FIN)
    p.list_user_groups("emp@x.com")
    assert {r.url.host for r in g.requests} <= {"oauth2.googleapis.com", "admin.googleapis.com"}


# ---- operations
def test_user_resolution_outcomes():
    p, g, _ = make()
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset("nobody@x.com")
    assert reason(e) == "user_not_found"
    g.users[UID_EMP]["suspended"] = True
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset("emp@x.com")
    assert reason(e) == "account_disabled"


def test_get_group_by_email_returns_canonical_id():
    p, *_ = make()
    grp = p.get_group("finance@x.com")
    assert (grp.id, grp.name) == (G_FIN, "Finance")
    with pytest.raises(ProviderError) as e:
        p.get_group("ghost@x.com")
    assert reason(e) == "group_not_found"


def test_list_groups_with_paging():
    p, g, _ = make()
    g.members = {G_FIN: {UID_EMP}, G_HR: {UID_EMP}}
    g.page_size = 1
    assert {x.name for x in p.list_user_groups("emp@x.com")} == {"Finance", "HR"}


def test_add_remove_and_idempotency():
    p, g, _ = make()
    p.add_user_to_group("emp@x.com", G_FIN)
    assert UID_EMP in g.members[G_FIN]
    p.add_user_to_group("emp@x.com", G_FIN)  # 409 duplicate = already done
    p.remove_user_from_group("emp@x.com", G_FIN)
    assert UID_EMP not in g.members[G_FIN]
    p.remove_user_from_group("emp@x.com", G_FIN)  # not a member = already done


def test_unknown_group_on_add_and_remove():
    p, *_ = make()
    for call in (p.add_user_to_group, p.remove_user_from_group):
        with pytest.raises(ProviderError) as e:
            call("emp@x.com", "nosuchgroup1")
        assert reason(e) == "group_not_found"


def test_suspend_and_unsuspend():
    p, g, _ = make()
    p.disable_user("emp@x.com")
    assert g.users[UID_EMP]["suspended"] is True
    p.enable_user("emp@x.com")
    assert g.users[UID_EMP]["suspended"] is False


def test_admins_cannot_be_suspended():
    p, g, _ = make()
    with pytest.raises(ProviderError) as e:
        p.disable_user("root@x.com")
    assert reason(e) == "target_is_admin"
    assert g.users[UID_ROOT]["suspended"] is False
    assert all(r.method != "PATCH" for r in g.google_requests())
    g.users[UID_ROOT]["suspended"] = True
    p.enable_user("root@x.com")  # re-enabling an admin is fine
    assert g.users[UID_ROOT]["suspended"] is False


# ---- Google failures
def test_permission_403_is_a_safe_code():
    p, g, _ = make()
    g.force["PATCH /users/"] = (403, "forbidden")
    with pytest.raises(ProviderError) as e:
        p.disable_user("emp@x.com")
    assert reason(e) == "google_403:forbidden" and KEY_PEM[:30] not in reason(e)


def test_5xx():
    p, g, _ = make()
    g.force["GET /admin/directory/v1/groups/"] = (500, "backendError")
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "google_500:backendError"


@pytest.mark.parametrize("style", ["429", "403rate"])
def test_throttling_retries_then_succeeds(style):
    p, g, sleeps = make()
    g.throttle_first, g.throttle_style, g.retry_after = 2, style, "3"
    assert p.get_group(G_FIN).name == "Finance"
    assert sleeps == [3.0, 3.0]


def test_throttle_without_retry_after_uses_backoff_and_is_bounded():
    p, g, sleeps = make()
    g.throttle_first, g.retry_after = 99, None
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "throttled" and sleeps == [1.0, 2.0]


def test_huge_retry_after_fails_fast():
    p, g, sleeps = make()
    g.throttle_first, g.retry_after = 1, "3600"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "throttled" and sleeps == []


def test_timeout_and_unreachable_on_api_calls():
    p, g, _ = make()
    p.get_group(G_FIN)
    g.raise_on = "timeout"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "timeout"
    g.raise_on = "connect"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "unreachable"


# ---- validation
@pytest.mark.parametrize("email", ["a'b@x.com", "a/b@x.com", "a b@x.com", "a@x.com?x=1",
                                   "../x@y.com", "nope", ""])
def test_bad_emails_never_reach_google(email):
    p, g, _ = make()
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset(email)
    assert reason(e) == "invalid_email" and g.requests == []


@pytest.mark.parametrize("gid", ["../users", "a/b", "a b", "grp?x=1", "", "x" * 41])
def test_bad_group_refs_never_reach_google(gid):
    p, g, _ = make()
    for call in (lambda: p.get_group(gid), lambda: p.add_user_to_group("emp@x.com", gid),
                 lambda: p.remove_user_from_group("emp@x.com", gid)):
        with pytest.raises(ProviderError) as e:
            call()
        assert reason(e) == "invalid_group_id"
    assert g.requests == []


# ---- config
@pytest.mark.parametrize("cfg", [
    dict(client_email="evil@example.com", private_key=KEY_PEM, admin_email=ADMIN),
    dict(client_email=SA, private_key="not a pem", admin_email=ADMIN),
    dict(client_email=SA, private_key=EC_PEM, admin_email=ADMIN),          # not RSA
    dict(client_email=SA, private_key=KEY_PEM, admin_email="nope"),
    dict(client_email=SA, private_key=KEY_PEM, admin_email=ADMIN, recovery_url="http://x"),
])
def test_invalid_config_rejected_without_echoing_key(cfg):
    with pytest.raises(ProviderError) as e:
        GoogleProvider(GoogleConfig(**cfg))
    assert "BEGIN" not in reason(e) and "not a pem" not in reason(e)


def test_config_repr_hides_private_key():
    r = repr(GoogleConfig(SA, KEY_PEM, ADMIN))
    assert "BEGIN" not in r and KEY_PEM[40:80] not in r


def test_custom_recovery_url():
    g = FakeGoogle()
    p = GoogleProvider(GoogleConfig(SA, KEY_PEM, ADMIN, "https://recover.corp.example/"),
                       client=g.client())
    assert p.begin_password_reset("emp@x.com").url == "https://recover.corp.example/"


def test_revoke_sessions_uses_only_the_security_scope():
    p, g, _ = make()
    p.revoke_sessions("emp@x.com")
    assert g.signed_out == [UID_EMP]
    assert {SCOPE_SECURITY} in g.issued                            # a token with just that scope
    assert all(not (SCOPE_SECURITY in s and len(s) > 1) for s in g.issued)


def test_revoke_needs_the_scope_to_be_authorised_by_the_customer():
    p, g, _ = make()
    g.granted = set(g.granted) - {SCOPE_SECURITY}                  # customer did not grant it
    p.get_group(G_FIN)
    with pytest.raises(ProviderError) as e:
        p.revoke_sessions("emp@x.com")
    assert reason(e) == "auth_failed:unauthorized_client" and not getattr(g, "signed_out", [])


# ---- 2-step verification counts (readiness evidence)
def test_mfa_summary_counts_active_users_with_read_only_scope():
    f = FakeGoogle()
    f.users[UID_EMP]["isEnrolledIn2Sv"] = True
    f.users[UID_BOSS]["suspended"] = True            # suspended accounts are not counted
    p, f, _ = make(f)
    s = p.mfa_summary()
    assert (s.enrolled, s.total) == (1, 2)
    assert all("readonly" in sc for sc in f.issued[-1]) and f.requests[-1].method == "GET"
    assert f.requests[-1].url.params["fields"] == "nextPageToken,users(isEnrolledIn2Sv,suspended)"


def test_mfa_summary_pages_and_failures():
    f = FakeGoogle()
    f.page_size = 2
    f.extra_users = [{"isEnrolledIn2Sv": True, "suspended": False}] * 5
    p, f, _ = make(f)
    assert (p.mfa_summary().enrolled, p.mfa_summary().total) == (5, 8)
    f.force["GET /users"] = (403, "insufficientPermissions")
    with pytest.raises(ProviderError):
        p.mfa_summary()
