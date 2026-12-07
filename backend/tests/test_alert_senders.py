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


def test_connectors_for_slack_teams_webhook_are_registered():
    assert set(senders.build_connectors(FakeHttp())) == {"slack", "teams", "webhook"}
