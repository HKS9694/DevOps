import hashlib
import hmac
import json
import socket

import pytest

from app.alerts import senders
from app.alerts.http import FakeHttp, Response, SafeHttp, check_status
from app.alerts.model import Alert, Config, SendError

A = Alert("high", "Key <unused> & old", "keys", "Old keys are a risk.", "https://app.example.test/security", 7)
T = Alert("low", "Test message from EsySecure Watch", "test", "This is a test.", "", None, test=True)
HOOK = "https://hooks.slack.com/services/T/B/secretpart"


def slack(http, alert=A):
    return senders.SlackConnector(http).send(Config("slack", {}, {"webhook_url": HOOK}), alert)


def test_slack_message_is_escaped_and_has_a_link():
    h = FakeHttp()
    slack(h)
    c = h.calls[0]
    assert c["url"] == HOOK and c["hosts"] == ("hooks.slack.com",)
    text = json.loads(c["body"])["text"]
    assert "*[HIGH] Key &lt;unused&gt; &amp; old*" in text and "Cloud" not in text and "API keys · Old keys are a risk." in text
    assert "<https://app.example.test/security|Open in EsySecure Watch>" in text
    assert "secretpart" not in text


def test_teams_sends_an_adaptive_card_with_a_button():
    h = FakeHttp()
    senders.TeamsConnector(h).send(Config("teams", {}, {"webhook_url": "https://x.logic.azure.com/workflows/1"}), A)
    msg = json.loads(h.calls[0]["body"])
    card = msg["attachments"][0]["content"]
    assert msg["type"] == "message" and card["type"] == "AdaptiveCard" and card["body"][0]["text"] == "[HIGH] Key <unused> & old"
    assert card["actions"][0]["url"] == "https://app.example.test/security"
    h2 = FakeHttp()
    senders.TeamsConnector(h2).send(Config("teams", {}, {"webhook_url": "https://x.logic.azure.com/workflows/1"}), T)
    assert "actions" not in json.loads(h2.calls[0]["body"])["attachments"][0]["content"]       # no link, no button


def test_webhook_is_signed_and_the_signature_checks_out():
    h = FakeHttp()
    senders.WebhookConnector(h, clock=lambda: 1700000000).send(Config("webhook", {"url": "https://hooks.example.com/in"}, {"signing_secret": "s3cret"}), A)
    c = h.calls[0]
    assert c["headers"]["X-EsySecure-Timestamp"] == "1700000000"
    want = "sha256=" + hmac.new(b"s3cret", b"1700000000." + c["body"], hashlib.sha256).hexdigest()
    assert c["headers"]["X-EsySecure-Signature"] == want
    body = json.loads(c["body"])
    assert body == {"event": "security_alert", "severity": "high", "title": "Key <unused> & old", "area": "keys", "why": "Old keys are a risk.",
                    "link": "https://app.example.test/security", "finding_id": 7, "sent_at": 1700000000}
    assert "s3cret" not in c["body"].decode()


@pytest.mark.parametrize("status,code", [(401, "auth_failed"), (403, "auth_failed"), (404, "not_found"), (410, "not_found"), (429, "rate_limited"),
                                         (500, "server_error"), (503, "server_error"), (400, "bad_request"), (302, "rejected")])
def test_status_codes_become_reason_codes(status, code):
    h = FakeHttp()
    h.replies = [Response(status, b"vendor said: secretpart")]
    with pytest.raises(SendError) as e:
        slack(h)
    assert e.value.code == code and "secretpart" not in str(e.value)


def test_network_errors_pass_through_as_codes():
    h = FakeHttp()
    h.replies = [SendError("timeout")]
    with pytest.raises(SendError) as e:
        slack(h)
    assert e.value.code == "timeout" and e.value.retry


def test_missing_address_is_a_stop():
    with pytest.raises(SendError) as e:
        senders.SlackConnector(FakeHttp()).send(Config("slack", {}, {}), A)
    assert e.value.code == "bad_address"


def test_check_status_accepts_2xx():
    assert check_status(Response(202)).status == 202


# ---- the real HTTP layer
class Pool:
    made: list = []

    def __init__(self, ip, **kw):
        self.ip, self.kw = ip, kw
        Pool.made.append(self)

    def request(self, method, uri, **kw):
        self.sent = (method, uri, kw)
        return type("R", (), {"status": 200, "read": lambda s, n, decode_content=True: b"ok", "release_conn": lambda s: None})()

    def close(self):
        pass


def resolver(*ips):
    return lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]


def test_connects_to_the_checked_ip_with_the_real_name_and_no_redirects():
    Pool.made = []
    r = SafeHttp(resolver("8.8.8.8"), Pool).request("POST", HOOK + "?a=1", {"X": "1"}, b"{}", ("hooks.slack.com",))
    assert r.status == 200 and r.body == b"ok"
    p = Pool.made[0]
    assert p.ip == "8.8.8.8" and p.kw["server_hostname"] == "hooks.slack.com" and p.kw["assert_hostname"] == "hooks.slack.com"
    assert p.kw["cert_reqs"] == "CERT_REQUIRED" and p.kw["retries"] is False
    m, uri, kw = p.sent
    assert uri == "/services/T/B/secretpart?a=1" and kw["redirect"] is False and kw["headers"]["Host"] == "hooks.slack.com"


@pytest.mark.parametrize("ips", [("127.0.0.1",), ("10.0.0.5",), ("169.254.169.254",), ("8.8.8.8", "10.0.0.5"), ("::1",)])
def test_a_name_that_points_inside_is_refused(ips):
    Pool.made = []
    with pytest.raises(SendError) as e:
        SafeHttp(resolver(*ips), Pool).request("POST", "https://hooks.example.com/x", {}, b"")
    assert e.value.code == "blocked_host" and Pool.made == []


@pytest.mark.parametrize("url", ["http://hooks.example.com/x", "https://127.0.0.1/x", "https://example.com:8443/x", "https://hooks.slack.com.evil.com/x"])
def test_bad_addresses_never_connect(url):
    Pool.made = []
    with pytest.raises(SendError) as e:
        SafeHttp(resolver("8.8.8.8"), Pool).request("POST", url, {}, b"", ("hooks.slack.com",) if "slack" in url else ())
    assert e.value.code == "bad_address" and Pool.made == []


def test_dns_failure_and_connection_failure_are_codes():
    def boom(*a, **k):
        raise OSError("dns")
    with pytest.raises(SendError) as e:
        SafeHttp(boom, Pool).request("POST", "https://hooks.example.com/x", {}, b"")
    assert e.value.code == "unreachable"

    class Bad(Pool):
        def request(self, *a, **k):
            raise ConnectionResetError("with secret text")
    with pytest.raises(SendError) as e:
        SafeHttp(resolver("8.8.8.8"), Bad).request("POST", "https://hooks.example.com/x", {}, b"")
    assert e.value.code == "unreachable" and "secret" not in str(e.value)

    class Slow(Pool):
        def request(self, *a, **k):
            raise TimeoutError()
    with pytest.raises(SendError) as e:
        SafeHttp(resolver("8.8.8.8"), Slow).request("POST", "https://hooks.example.com/x", {}, b"")
    assert e.value.code == "timeout"


def test_every_destination_kind_has_a_connector():
    assert set(senders.build_connectors(FakeHttp())) == {"slack", "teams", "webhook", "jira", "servicenow", "zoho_desk"}


# ---- ticketing tools
JIRA = Config("jira", {"site_url": "https://acme.atlassian.net/", "email": "bot@acme.com", "project_key": "SEC", "issue_type": "Bug"}, {"api_token": "jira-secret-token"})
SNOW = Config("servicenow", {"instance_url": "https://acme.service-now.com", "username": "svc"}, {"password": "snow-secret-pass"})
ZOHO = Config("zoho_desk", {"region": "in", "org_id": "777", "department_id": "888", "client_id": "cid"}, {"client_secret": "zoho-secret", "refresh_token": "zoho-refresh"})


def test_jira_creates_an_issue_and_returns_its_key():
    h = FakeHttp()
    h.replies = [Response(201, b'{"id":"1","key":"SEC-42"}')]
    ref = senders.JiraConnector(h).send(JIRA, A)
    assert ref == "SEC-42"
    c = h.calls[0]
    assert c["url"] == "https://acme.atlassian.net/rest/api/3/issue" and c["hosts"] == ("atlassian.net",)
    import base64
    assert base64.b64decode(c["headers"]["Authorization"].split()[1]) == b"bot@acme.com:jira-secret-token"
    f = json.loads(c["body"])["fields"]
    assert f["project"] == {"key": "SEC"} and f["issuetype"] == {"name": "Bug"} and f["summary"].startswith("[EsySecure Watch] HIGH: Key <unused>")
    assert "esysecure-watch" in f["labels"] and "keys" in f["labels"]
    assert "jira-secret-token" not in c["body"].decode() and "https://app.example.test/security" in c["body"].decode()


def test_jira_default_issue_type_and_test_ticket():
    h = FakeHttp()
    cfg = Config("jira", {"site_url": "https://acme.atlassian.net", "email": "b@a.c", "project_key": "SEC"}, {"api_token": "t"})
    senders.JiraConnector(h).send(cfg, T)
    f = json.loads(h.calls[0]["body"])["fields"]
    assert f["issuetype"] == {"name": "Task"} and "test" in f["labels"] and "Severity" not in json.dumps(f)


def test_jira_errors_become_codes():
    for status, code in ((401, "auth_failed"), (404, "not_found"), (400, "bad_request"), (500, "server_error")):
        h = FakeHttp()
        h.replies = [Response(status, b'{"errorMessages":["Project SEC secret"]}')]
        with pytest.raises(SendError) as e:
            senders.JiraConnector(h).send(JIRA, A)
        assert e.value.code == code and "secret" not in str(e.value)


def test_servicenow_creates_an_incident_with_urgency_from_severity():
    h = FakeHttp()
    h.replies = [Response(201, b'{"result":{"number":"INC0010007","sys_id":"abc"}}')]
    assert senders.ServiceNowConnector(h).send(SNOW, Alert("critical", "Root has no MFA", "cloud", "", "", 3)) == "INC0010007"
    c = h.calls[0]
    assert c["url"] == "https://acme.service-now.com/api/now/table/incident" and c["hosts"] == ("service-now.com",)
    body = json.loads(c["body"])
    assert body["urgency"] == "1" and body["impact"] == "1" and body["short_description"].startswith("[EsySecure Watch] CRITICAL: Root has no MFA")
    assert "snow-secret-pass" not in c["body"].decode()
    h2 = FakeHttp()
    senders.ServiceNowConnector(h2).send(SNOW, Alert("low", "x", "keys", "", "", 1))
    assert json.loads(h2.calls[0]["body"])["urgency"] == "3"


def test_servicenow_auth_failure():
    h = FakeHttp()
    h.replies = [Response(401, b"{}")]
    with pytest.raises(SendError) as e:
        senders.ServiceNowConnector(h).send(SNOW, A)
    assert e.value.code == "auth_failed"


def zoho_replies(h, *extra):
    h.replies = [Response(200, b'{"access_token":"tok-1","expires_in":3600}'), *extra]


def test_zoho_gets_a_token_then_creates_a_ticket_and_reuses_the_token():
    h, now = FakeHttp(), [1000.0]
    z = senders.ZohoDeskConnector(h, clock=lambda: now[0])
    zoho_replies(h, Response(201, b'{"ticketNumber":"101"}'), Response(201, b'{"ticketNumber":"102"}'))
    assert z.send(ZOHO, A) == "101"
    tok, ticket = h.calls
    assert tok["url"] == "https://accounts.zoho.in/oauth/v2/token" and b"grant_type=refresh_token" in tok["body"] and tok["hosts"] == ("accounts.zoho.in",)
    assert ticket["url"] == "https://desk.zoho.in/api/v1/tickets" and ticket["headers"]["Authorization"] == "Zoho-oauthtoken tok-1"
    assert ticket["headers"]["orgId"] == "777" and ticket["hosts"] == ("desk.zoho.in",)
    body = json.loads(ticket["body"])
    assert body["departmentId"] == "888" and body["priority"] == "High" and "zoho-secret" not in ticket["body"].decode()
    assert z.send(ZOHO, A) == "102" and len(h.calls) == 3                      # same token, no second token request
    now[0] += 3600
    zoho_replies(h, Response(201, b'{"ticketNumber":"103"}'))
    z.send(ZOHO, A)
    assert h.calls[3]["url"].endswith("/oauth/v2/token")                         # expired: a new token


def test_zoho_bad_refresh_token_and_refused_ticket_token():
    h = FakeHttp()
    h.replies = [Response(400, b'{"error":"invalid_code"}')]
    with pytest.raises(SendError) as e:
        senders.ZohoDeskConnector(h).send(ZOHO, A)
    assert e.value.code == "auth_failed"
    h2 = FakeHttp()
    z = senders.ZohoDeskConnector(h2)
    zoho_replies(h2, Response(401, b"{}"))
    with pytest.raises(SendError):
        z.send(ZOHO, A)
    zoho_replies(h2, Response(201, b'{"ticketNumber":"1"}'))
    z.send(ZOHO, A)
    assert sum(c["url"].endswith("/oauth/v2/token") for c in h2.calls) == 2      # the refused token was dropped: the next send made a new one


def test_zoho_token_without_access_token_is_auth_failed():
    h = FakeHttp()
    h.replies = [Response(200, b'{"error":"x"}')]
    with pytest.raises(SendError) as e:
        senders.ZohoDeskConnector(h).send(ZOHO, A)
    assert e.value.code == "auth_failed"
