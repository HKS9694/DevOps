import pytest

from app.integrations import ProviderError
from app.m365 import M365Config, M365Provider
from tests.fake_graph import CLIENT, DIR, G_FIN, G_HR, SECRET, UID_EMP, FakeGraph


def make(graph=None, **kw):
    graph = graph or FakeGraph()
    sleeps = []
    clock = kw.pop("clock", None)
    extra = {"clock": clock} if clock else {}
    p = M365Provider(M365Config(DIR, CLIENT, SECRET), client=graph.client(),
                     sleep=sleeps.append, **extra)
    return p, graph, sleeps


def reason(exc_info) -> str:
    return str(exc_info.value)


# ---- success paths
def test_token_request_and_caching():
    p, g, _ = make()
    p.get_group(G_FIN)
    p.get_group(G_HR)
    assert g.token_calls == 1
    tok = g.requests[0]
    assert tok.url.path == f"/{DIR}/oauth2/v2.0/token"
    assert b"client_credentials" in tok.content and b".default" in tok.content
    assert all(r.headers["Authorization"] == "Bearer tok1" for r in g.graph_requests())


def test_expired_token_is_refreshed():
    now = [0.0]
    p, g, _ = make(clock=lambda: now[0])
    p.get_group(G_FIN)
    now[0] = 10_000
    p.get_group(G_FIN)
    assert g.token_calls == 2


def test_password_reset_returns_portal_url_and_changes_nothing():
    p, g, _ = make()
    out = p.begin_password_reset("emp@x.com")
    assert out.url == "https://aka.ms/sspr"
    assert {r.method for r in g.graph_requests()} == {"GET"}  # read-only: no password written


def test_custom_sspr_url():
    g = FakeGraph()
    p = M365Provider(M365Config(DIR, CLIENT, SECRET, "https://sspr.corp.example/"),
                     client=g.client())
    assert p.begin_password_reset("emp@x.com").url == "https://sspr.corp.example/"


def test_list_groups_with_paging():
    p, g, _ = make()
    g.members = {G_FIN: {UID_EMP}, G_HR: {UID_EMP}}
    g.page_size = 1
    assert {x.name for x in p.list_user_groups("emp@x.com")} == {"Finance", "HR"}


def test_add_remove_group_member():
    p, g, _ = make()
    p.add_user_to_group("emp@x.com", G_FIN)
    assert UID_EMP in g.members[G_FIN]
    p.remove_user_from_group("emp@x.com", G_FIN)
    assert UID_EMP not in g.members[G_FIN]


def test_add_existing_member_is_idempotent():
    p, g, _ = make()
    p.add_user_to_group("emp@x.com", G_HR)  # already a member
    assert g.members[G_HR] == {UID_EMP}


def test_remove_non_member_is_idempotent_but_unknown_group_fails():
    p, g, _ = make()
    p.remove_user_from_group("boss@x.com", G_HR)  # not a member -> fine
    with pytest.raises(ProviderError) as e:
        p.remove_user_from_group("boss@x.com", "bbbbbbbb-0000-0000-0000-00000000ffff")
    assert reason(e) == "group_not_found"


def test_disable_and_enable():
    p, g, _ = make()
    p.disable_user("emp@x.com")
    assert g.users[UID_EMP]["accountEnabled"] is False
    p.enable_user("emp@x.com")
    assert g.users[UID_EMP]["accountEnabled"] is True


def test_get_group():
    p, *_ = make()
    assert p.get_group(G_FIN).name == "Finance"
    with pytest.raises(ProviderError) as e:
        p.get_group("bbbbbbbb-0000-0000-0000-00000000ffff")
    assert reason(e) == "group_not_found"


# ---- user resolution
def test_unknown_and_disabled_user():
    p, g, _ = make()
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset("nobody@x.com")
    assert reason(e) == "user_not_found"
    g.users[UID_EMP]["accountEnabled"] = False
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset("emp@x.com")
    assert reason(e) == "account_disabled"


def test_ambiguous_user():
    p, g, _ = make()
    g.users["dup"] = {**g.users[UID_EMP], "id": "aaaaaaaa-0000-0000-0000-0000000000ff"}
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset("emp@x.com")
    assert reason(e) == "user_ambiguous"


# ---- Graph failures
def test_403_becomes_provider_error_without_leaking():
    p, g, _ = make()
    g.force["PATCH /users/"] = 403
    with pytest.raises(ProviderError) as e:
        p.disable_user("emp@x.com")
    assert reason(e) == "graph_403:Authorization_RequestDenied"
    assert SECRET not in reason(e) and "tok" not in reason(e)


def test_404_and_5xx():
    p, g, _ = make()
    g.force["GET /groups/"] = 500
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e).startswith("graph_500")


def test_throttling_retries_after_header_then_succeeds():
    p, g, sleeps = make()
    g.throttle_first, g.retry_after = 2, "3"
    assert p.get_group(G_FIN).name == "Finance"
    assert sleeps == [3.0, 3.0]


def test_throttling_exhausted():
    p, g, sleeps = make()
    g.throttle_first = 99
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "throttled" and len(sleeps) == 2  # bounded retries


def test_huge_retry_after_fails_fast():
    p, g, sleeps = make()
    g.throttle_first, g.retry_after = 1, "3600"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "throttled" and sleeps == []


def test_timeout_and_unreachable():
    p, g, _ = make()
    p.get_group(G_FIN)  # token cached
    g.raise_on = "timeout"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "timeout"
    g.raise_on = "connect"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "unreachable"


def test_timeout_during_token_fetch():
    p, g, _ = make()
    g.raise_on = "timeout"
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "auth_timeout"


@pytest.mark.parametrize("status", [400, 401])
def test_token_rejection_does_not_leak_secret(status):
    p, g, _ = make()
    g.token_status = status
    with pytest.raises(ProviderError) as e:
        p.get_group(G_FIN)
    assert reason(e) == "auth_failed" and SECRET not in reason(e)


def test_revoked_token_is_refreshed_once():
    p, g, _ = make()
    p.get_group(G_FIN)
    g.revoke_next_token = True
    assert p.get_group(G_FIN).name == "Finance"
    assert g.token_calls == 2


# ---- input validation / SSRF
@pytest.mark.parametrize("gid", ["../../users", "bbbbbbbb-0000-0000-0000-000000000001/x",
                                 "not-a-guid", "", "bbbbbbbb-0000-0000-0000-000000000001?x=1"])
def test_bad_group_ids_never_reach_graph(gid):
    p, g, _ = make()
    for call in (lambda: p.get_group(gid), lambda: p.add_user_to_group("emp@x.com", gid),
                 lambda: p.remove_user_from_group("emp@x.com", gid)):
        with pytest.raises(ProviderError) as e:
            call()
        assert reason(e) == "invalid_group_id"
    assert g.requests == []


@pytest.mark.parametrize("email", ["a'b@x.com", "x@y.com' or 1 eq 1 or mail eq 'z",
                                   "a/b@x.com", "a b@x.com", "a@x.com?x=1", "nope", ""])
def test_bad_emails_never_reach_graph(email):
    p, g, _ = make()
    with pytest.raises(ProviderError) as e:
        p.begin_password_reset(email)
    assert reason(e) == "invalid_email" and g.requests == []


def test_paging_link_off_graph_host_is_not_followed():
    p, g, _ = make()
    g.members = {G_FIN: {UID_EMP}, G_HR: {UID_EMP}}
    g.page_size, g.bad_next_link = 1, True
    with pytest.raises(ProviderError) as e:
        p.list_user_groups("emp@x.com")
    assert reason(e) == "invalid_paging_link"
    assert all(r.url.host != "evil.example.com" for r in g.requests)


@pytest.mark.parametrize("cfg", [
    dict(directory_id="x/../y", client_id=CLIENT, client_secret="s"),
    dict(directory_id=DIR, client_id="nope", client_secret="s"),
    dict(directory_id=DIR, client_id=CLIENT, client_secret=""),
    dict(directory_id=DIR, client_id=CLIENT, client_secret="s", sspr_url="http://insecure"),
])
def test_invalid_config_rejected(cfg):
    with pytest.raises(ProviderError):
        M365Provider(M365Config(**cfg))


def test_domain_directory_id_allowed():
    M365Provider(M365Config("contoso.onmicrosoft.com", CLIENT, "s"))


def test_config_repr_hides_secret():
    assert SECRET not in repr(M365Config(DIR, CLIENT, SECRET))


def test_http_client_url_logging_is_quiet():
    import logging

    from app.logging_config import setup_logging
    setup_logging()
    for name in ("httpx", "httpx2", "httpcore", "anthropic"):
        assert logging.getLogger(name).level >= logging.WARNING


def test_revoke_sessions_calls_graph_with_the_users_id():
    p, g, _ = make()
    p.revoke_sessions("emp@x.com")
    req = [r for r in g.graph_requests() if r.method == "POST"][0]
    assert req.url.path == f"/v1.0/users/{UID_EMP}/revokeSignInSessions"
    assert g.revoked == [UID_EMP]


def test_revoke_sessions_failures_are_safe_codes():
    p, g, _ = make()
    g.force["POST /v1.0/users"] = 403
    with pytest.raises(ProviderError) as e:
        p.revoke_sessions("emp@x.com")
    assert reason(e).startswith("graph_403") and SECRET not in reason(e)
    with pytest.raises(ProviderError) as e:
        p.revoke_sessions("nobody@x.com")
    assert reason(e) == "user_not_found"


# ---- MFA counts (readiness evidence)
def test_mfa_summary_counts_registered_accounts_and_selects_only_the_boolean():
    g = FakeGraph()
    g.users[UID_EMP]["mfa"] = True
    p, g, _ = make(g)
    s = p.mfa_summary()
    assert (s.enrolled, s.total) == (1, 2)
    req = g.graph_requests()[-1]
    assert req.url.path.endswith("/reports/authenticationMethods/userRegistrationDetails")
    assert req.url.params["$select"] == "isMfaRegistered" and req.method == "GET"


def test_mfa_summary_follows_pages_and_never_leaves_graph():
    g = FakeGraph()
    g.page_size = 2
    g.extra_mfa_rows = [{"isMfaRegistered": True}] * 5
    p, g, _ = make(g)
    assert (p.mfa_summary().enrolled, p.mfa_summary().total) == (5, 7)
    g.bad_next_link = True
    p2, _, _ = make(g)
    with pytest.raises(ProviderError) as e:
        p2.mfa_summary()
    assert reason(e) == "invalid_paging_link"


def test_mfa_summary_permission_failure_is_a_reason_code_without_leaks():
    g = FakeGraph()
    g.force["GET /reports/authenticationMethods"] = 403
    p, g, _ = make(g)
    with pytest.raises(ProviderError) as e:
        p.mfa_summary()
    assert SECRET not in reason(e) and "graph_403" in reason(e)
