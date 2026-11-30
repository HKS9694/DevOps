import json
import logging

import httpx
import pytest

from app.breach import Breach, BreachSourceError, HibpSource, clean_breach

KEY = "hibp-super-secret-key"
UA = "it-helpdesk-test"


def raw_breach(**kw):
    """What a provider might send: lots of fields, including ones we must never keep."""
    return {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
            "AddedDate": "2013-12-04T00:00:00Z", "PwnCount": 152445165,
            "Description": "<p>In October 2013 ... password hints</p>",
            "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
            "IsVerified": True, "IsFabricated": False, "IsSensitive": False, "IsSpamList": False,
            "Password": "hunter2", "PasswordHash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "Emails": ["a@x.com"], "Token": "tok-123", **kw}


class Fake:
    def __init__(self, handler=None):
        self.requests: list[httpx.Request] = []
        self.handler = handler

    def client(self):
        def h(req):
            self.requests.append(req)
            return self.handler(req)
        return httpx.Client(transport=httpx.MockTransport(h))


def source(handler, **kw):
    f = Fake(handler)
    sleeps = []
    return HibpSource(KEY, UA, f.client(), sleep=sleeps.append, **kw), f, sleeps


# ---- mapping: only name, date and data-type labels survive
def test_email_lookup_keeps_only_whitelisted_facts():
    s, f, _ = source(lambda r: httpx.Response(200, json=[raw_breach()]))
    (b,) = s.lookup_email("jane.doe+x@acme.example.com")
    assert b == Breach("Adobe", "2013-10-04", ("Email addresses", "Password hints", "Passwords", "Usernames"))
    blob = repr(b) + json.dumps(b.__dict__, default=list)
    for secret in ("hunter2", "5f4dcc3b", "tok-123", "a@x.com", "password hints</p>", "152445165"):
        assert secret not in blob
    assert set(b.__dataclass_fields__) == {"name", "date", "data_classes"}   # nowhere to put anything else


def test_request_shape_headers_and_encoding():
    s, f, _ = source(lambda r: httpx.Response(200, json=[]))
    s.lookup_email("jane.doe+x@acme.example.com")
    req = f.requests[0]
    assert req.url.host == "haveibeenpwned.com"
    assert req.url.raw_path.decode().startswith("/api/v3/breachedaccount/jane.doe%2Bx%40acme.example.com")
    assert req.url.params["truncateResponse"] == "false"
    assert req.headers["hibp-api-key"] == KEY and req.headers["user-agent"] == UA


def test_no_breach_is_an_empty_list():
    s, *_ = source(lambda r: httpx.Response(404))
    assert s.lookup_email("clean@acme.example.com") == []


@pytest.mark.parametrize("bad", [
    {"Name": "../etc/passwd"}, {"Name": ""}, {"Name": None}, {"Name": "x" * 200}, {"IsFabricated": True},
])
def test_unusable_breach_objects_are_skipped(bad):
    s, *_ = source(lambda r: httpx.Response(200, json=[raw_breach(**bad), raw_breach(Name="Good")]))
    assert [b.name for b in s.lookup_email("a@acme.example.com")] == ["Good"]


def test_dates_and_labels_are_validated_and_bounded():
    b = clean_breach(raw_breach(BreachDate="not a date", DataClasses=["Passwords", 5, None, "x" * 99,
                                                                    "<script>", *[f"Label {i}" for i in range(80)]]))
    assert b.date is None and "Passwords" in b.data_classes
    assert all(isinstance(c, str) and "<" not in c and len(c) <= 60 for c in b.data_classes)
    assert len(b.data_classes) <= 40
    assert clean_breach(raw_breach(DataClasses="Passwords")).data_classes == ()
    assert clean_breach("nope") is None and clean_breach(None) is None


@pytest.mark.parametrize("payload", [{"Name": "x"}, "text", 5, None])
def test_wrong_top_level_shape_is_an_error(payload):
    s, *_ = source(lambda r: httpx.Response(200, json=payload))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email("a@acme.example.com")
    assert e.value.reason == "invalid_response"


def test_non_json_body_is_an_error():
    s, *_ = source(lambda r: httpx.Response(200, text="<html>"))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email("a@acme.example.com")
    assert e.value.reason == "invalid_response"


# ---- input is validated before anything goes on the wire
@pytest.mark.parametrize("email", ["", "no-at", "a b@x.com", "a/b@x.com", "a@x.com/../admin", "a@x.com?x=1", None, 5])
def test_bad_emails_are_never_sent(email):
    s, f, _ = source(lambda r: httpx.Response(200, json=[]))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email(email)
    assert e.value.reason == "invalid_input" and f.requests == []


@pytest.mark.parametrize("domain", ["", "localhost", "1.2.3.4", "Acme.com", "acme.com/x", "a b.com", "gmail.com", None])
def test_bad_domains_are_never_sent(domain):
    s, f, _ = source(lambda r: httpx.Response(200, json={}))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_domain(domain)
    assert e.value.reason == "invalid_input" and f.requests == []


# ---- domain search
def test_domain_lookup_maps_aliases_to_breach_names():
    payload = {"Jane.Doe": ["Adobe", "LinkedIn"], "bob": ["Adobe"], "../x": ["Adobe"], "ok": ["bad/name"],
               "mallory": "Adobe", "": ["Adobe"]}
    s, f, _ = source(lambda r: httpx.Response(200, json=payload))
    assert s.lookup_domain("acme.example.com") == {"jane.doe": ["Adobe", "LinkedIn"], "bob": ["Adobe"]}
    assert f.requests[0].url.path == "/api/v3/breacheddomain/acme.example.com"


def test_domain_with_no_hits_and_oversized_answers():
    s, *_ = source(lambda r: httpx.Response(404))
    assert s.lookup_domain("acme.example.com") == {}
    big = {f"u{i}": ["Adobe"] for i in range(20_001)}
    s, *_ = source(lambda r: httpx.Response(200, json=big))
    with pytest.raises(BreachSourceError):
        s.lookup_domain("acme.example.com")


def test_breach_details_are_cached_and_validated():
    calls = []

    def h(req):
        calls.append(req.url.path)
        return httpx.Response(200, json=raw_breach(Name="LinkedIn"))
    s, *_ = source(h)
    assert s.breach_details("LinkedIn").name == "LinkedIn"
    assert s.breach_details("LinkedIn").name == "LinkedIn"
    assert calls == ["/api/v3/breach/LinkedIn"]
    with pytest.raises(BreachSourceError):
        s.breach_details("../x")
    s2, *_ = source(lambda r: httpx.Response(404))
    with pytest.raises(BreachSourceError) as e:
        s2.breach_details("Nope")
    assert e.value.reason == "not_found"


# ---- failures
@pytest.mark.parametrize("status,reason", [(401, "auth"), (403, "auth"), (500, "unavailable"), (502, "unavailable"), (400, "unavailable")])
def test_http_errors_map_to_reasons(status, reason):
    s, *_ = source(lambda r: httpx.Response(status, text=f"details with {KEY}"))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email("a@acme.example.com")
    assert e.value.reason == reason and KEY not in repr(e.value)


def test_rate_limits_are_retried_a_bounded_number_of_times():
    seq = [429, 429, 200]
    s, f, sleeps = source(lambda r: httpx.Response(seq.pop(0), headers={"retry-after": "3"}, json=[raw_breach()]))
    assert len(s.lookup_email("a@acme.example.com")) == 1 and sleeps == [3.0, 3.0]
    s, f, sleeps = source(lambda r: httpx.Response(429, headers={"retry-after": "1"}))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email("a@acme.example.com")
    assert e.value.reason == "rate_limited" and len(f.requests) == 3 and len(sleeps) == 2


def test_a_huge_retry_after_fails_fast():
    s, f, sleeps = source(lambda r: httpx.Response(429, headers={"retry-after": "3600"}))
    with pytest.raises(BreachSourceError):
        s.lookup_email("a@acme.example.com")
    assert sleeps == [] and len(f.requests) == 1


def test_timeouts_and_network_errors():
    def slow(req):
        raise httpx.ReadTimeout("t", request=req)

    def down(req):
        raise httpx.ConnectError("c", request=req)
    for handler, reason in ((slow, "timeout"), (down, "unavailable")):
        s, *_ = source(handler)
        with pytest.raises(BreachSourceError) as e:
            s.lookup_email("a@acme.example.com")
        assert e.value.reason == reason


def test_the_key_never_appears_in_repr_errors_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    s, *_ = source(lambda r: httpx.Response(401, text=KEY))
    with pytest.raises(BreachSourceError) as e:
        s.lookup_email("a@acme.example.com")
    assert KEY not in repr(s) and KEY not in repr(e.value) and KEY not in caplog.text


def test_a_missing_key_is_refused():
    with pytest.raises(BreachSourceError) as e:
        HibpSource("")
    assert e.value.reason == "auth"
