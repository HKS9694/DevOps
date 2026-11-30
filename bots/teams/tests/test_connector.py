import json
import logging

import httpx
import pytest

from it_teams_bot.connector import ConnectorClient, ConnectorError, TokenProvider

APP = "22222222-2222-2222-2222-222222222222"
TENANT = "11111111-1111-1111-1111-111111111111"
SECRET = "super-secret-bot-password"
SVC = "https://smba.trafficmanager.net/emea/"
CONV = "a:1AbCdEf"


class Fake:
    """Stands in for login.microsoftonline.com and the Bot Connector."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.token_calls = 0
        self.token_status = 200
        self.expires_in = 3600
        self.fail_first = []          # statuses to answer with before succeeding
        self.raise_on: str | None = None
        self.members = {"29:user1": {"id": "29:user1", "name": "Emma", "email": "emma@x.com",
                                     "userPrincipalName": "emma@x.com", "aadObjectId": "aad-1"}}

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def handle(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if self.raise_on == "timeout":
            raise httpx.ReadTimeout("t", request=req)
        if self.raise_on == "connect":
            raise httpx.ConnectError("c", request=req)
        if req.url.host == "login.microsoftonline.com":
            self.token_calls += 1
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "invalid_client",
                                                               "error_description": SECRET})
            return httpx.Response(200, json={"access_token": f"tok{self.token_calls}",
                                             "expires_in": self.expires_in})
        assert req.url.host == "smba.trafficmanager.net", f"unexpected host {req.url.host}"
        if self.fail_first:
            status = self.fail_first.pop(0)
            return httpx.Response(status, headers={"Retry-After": "2"}, json={"error": "x"})
        if req.method == "GET" and "/members/" in req.url.path:
            m = self.members.get(req.url.path.rsplit("/", 1)[1].replace("%3A", ":"))
            return httpx.Response(200, json=m) if m else httpx.Response(404)
        if req.method == "POST":
            return httpx.Response(201, json={"id": "act-1"})
        return httpx.Response(200, json={"id": "act-1"})

    def connector_requests(self):
        return [r for r in self.requests if r.url.host == "smba.trafficmanager.net"]


def make(fake=None, clock=None):
    fake = fake or Fake()
    sleeps = []
    kw = {"clock": clock} if clock else {}
    tokens = TokenProvider(APP, SECRET, TENANT, client=fake.client(), **kw)
    return ConnectorClient(tokens, fake.client(), sleep=sleeps.append), fake, sleeps


# ---- token
def test_token_request_shape_and_caching():
    c, f, _ = make()
    c.send_activity(SVC, CONV, {"type": "message"})
    c.send_activity(SVC, CONV, {"type": "message"})
    assert f.token_calls == 1
    tok = f.requests[0]
    assert str(tok.url) == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    body = tok.read().decode()
    assert "grant_type=client_credentials" in body and "api.botframework.com" in body
    assert all(r.headers["Authorization"] == "Bearer tok1" for r in f.connector_requests())


def test_token_is_refreshed_after_expiry_and_after_a_401():
    now = [0.0]
    c, f, _ = make(clock=lambda: now[0])
    c.send_activity(SVC, CONV, {})
    now[0] = 10_000
    c.send_activity(SVC, CONV, {})
    assert f.token_calls == 2
    f.fail_first = [401]
    c.send_activity(SVC, CONV, {})
    assert f.token_calls == 3


@pytest.mark.parametrize("status", [400, 401, 500])
def test_token_failures_do_not_leak_the_secret(status):
    c, f, _ = make()
    f.token_status = status
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == "auth_failed" and SECRET not in repr(e.value)
    assert f.connector_requests() == []


def test_secret_is_not_in_repr_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    c, f, _ = make()
    c.send_activity(SVC, CONV, {})
    assert SECRET not in repr(c._tokens) and SECRET not in caplog.text


@pytest.mark.parametrize("app,tenant,secret", [("x", TENANT, "s"), (APP, "../t", "s"), (APP, TENANT, "")])
def test_invalid_bot_config_is_refused(app, tenant, secret):
    with pytest.raises(ConnectorError):
        TokenProvider(app, secret, tenant)


# ---- operations
def test_send_update_and_member_requests():
    c, f, _ = make()
    assert c.send_activity(SVC, CONV, {"type": "message", "text": "hi"}) == "act-1"
    c.update_activity(SVC, CONV, "act-1", {"type": "message", "text": "bye"})
    member = c.get_member(SVC, CONV, "29:user1")
    assert member["email"] == "emma@x.com"
    send, update, get = f.connector_requests()
    assert (send.method, send.url.raw_path.decode()) == ("POST", "/emea/v3/conversations/a%3A1AbCdEf/activities")
    assert json.loads(send.read()) == {"type": "message", "text": "hi"}
    assert (update.method, update.url.raw_path.decode()) == ("PUT", "/emea/v3/conversations/a%3A1AbCdEf/activities/act-1")
    assert json.loads(update.read())["id"] == "act-1"
    assert (get.method, get.url.raw_path.decode()) == ("GET", "/emea/v3/conversations/a%3A1AbCdEf/members/29%3Auser1")


# ---- the service URL allowlist is enforced before anything is sent
@pytest.mark.parametrize("url", ["https://evil.example/", "http://smba.trafficmanager.net/emea/",
                                 "https://169.254.169.254/latest", "https://smba.trafficmanager.net@evil.example/"])
def test_forged_service_urls_are_never_contacted_and_never_get_a_token(url):
    c, f, _ = make()
    for call in (lambda: c.send_activity(url, CONV, {}), lambda: c.update_activity(url, CONV, "a", {}),
                 lambda: c.get_member(url, CONV, "29:user1")):
        with pytest.raises(ConnectorError) as e:
            call()
        assert e.value.reason == "service_url_not_allowed"
    assert f.requests == []                        # not even the token endpoint was called


@pytest.mark.parametrize("conv", ["", "a b", "../../x", "a/b", "a?x=1", "x" * 300, None])
def test_bad_conversation_ids_are_refused_before_any_request(conv):
    c, f, _ = make()
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, conv, {})
    assert e.value.reason == "invalid_reference" and f.requests == []


@pytest.mark.parametrize("bad", ["", "a b", "../x", "a/b", "x?y"])
def test_bad_activity_and_member_ids_are_refused(bad):
    c, f, _ = make()
    with pytest.raises(ConnectorError):
        c.update_activity(SVC, CONV, bad, {})
    with pytest.raises(ConnectorError):
        c.get_member(SVC, CONV, bad)
    assert f.requests == []


# ---- failure handling
def test_throttling_is_retried_a_bounded_number_of_times():
    c, f, sleeps = make()
    f.fail_first = [429, 429]
    c.send_activity(SVC, CONV, {})
    assert sleeps == [2.0, 2.0]
    f.fail_first = [429, 429, 429]
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == "throttled"


def test_huge_retry_after_fails_fast():
    c, f, sleeps = make()
    f.fail_first = [429]
    orig = f.handle

    def slow(req):
        r = orig(req)
        if r.status_code == 429:
            r.headers["Retry-After"] = "3600"
        return r
    c._client = httpx.Client(transport=httpx.MockTransport(slow))
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == "throttled" and sleeps == []


@pytest.mark.parametrize("status,reason", [(403, "http_403"), (404, "http_404"), (500, "http_500")])
def test_http_errors_become_short_reasons(status, reason):
    c, f, _ = make()
    f.fail_first = [status]
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == reason


def test_timeouts_and_network_errors():
    c, f, _ = make()
    c.send_activity(SVC, CONV, {})            # token cached
    f.raise_on = "timeout"
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == "timeout"
    f.raise_on = "connect"
    with pytest.raises(ConnectorError) as e:
        c.send_activity(SVC, CONV, {})
    assert e.value.reason == "unreachable"
    c2, f2, _ = make()
    f2.raise_on = "timeout"
    with pytest.raises(ConnectorError) as e:
        c2.send_activity(SVC, CONV, {})
    assert e.value.reason == "auth_timeout"
