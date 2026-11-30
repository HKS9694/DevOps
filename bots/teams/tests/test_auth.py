import httpx
import pytest

from it_teams_bot.auth import AuthFailed, HttpJwks, TokenVerifier
from tests.jwt_helpers import (
    APP_ID,
    OTHER_PRIV,
    SVC,
    FakeJwks,
    bearer,
    forged_hs256,
    forged_none,
    jwk,
    token,
)


def verify(authorization, service_url=SVC, jwks=None, app_id=APP_ID):
    return TokenVerifier(jwks or FakeJwks()).verify(authorization, app_id, service_url)


def code(authorization, **kw) -> str:
    with pytest.raises(AuthFailed) as e:
        verify(authorization, **kw)
    return e.value.code


# ---- accepted
def test_valid_token_is_accepted():
    assert verify(bearer(token()))["aud"] == APP_ID


@pytest.mark.parametrize("aud", [APP_ID, f"api://{APP_ID}", f"api://botid-{APP_ID}"])
def test_the_documented_audience_forms_are_accepted(aud):
    assert verify(bearer(token(aud=aud)))


def test_service_url_comparison_ignores_trailing_slash_and_host_case():
    assert verify(bearer(token(serviceurl="https://SMBA.trafficmanager.net/emea")))
    assert verify(bearer(token()), service_url="https://smba.trafficmanager.net/emea")


def test_small_clock_skew_is_tolerated_large_is_not():
    assert verify(bearer(token(exp_in=-60)))        # within the 5 minute leeway
    assert code(bearer(token(exp_in=-900))) == "invalid_token"


# ---- rejected
@pytest.mark.parametrize("kw", [
    dict(aud="someone-elses-bot"), dict(aud="api://other"), dict(iss="https://evil.example"),
    dict(iss="https://sts.windows.net/x/"), dict(nbf_in=3600), dict(key=OTHER_PRIV),
    dict(kid="unknown-kid"), dict(kid=None),
])
def test_bad_tokens_are_rejected(kw):
    assert code(bearer(token(**kw))) == "invalid_token"


def test_a_token_for_another_bot_app_is_rejected():
    assert code(bearer(token(app_id="33333333-3333-3333-3333-333333333333"))) == "invalid_token"


def test_alg_none_and_hs256_confusion_are_rejected():
    assert code(bearer(forged_none())) == "invalid_token"
    assert code(bearer(forged_hs256())) == "invalid_token"


def test_tampered_and_garbage_tokens_are_rejected():
    h, p, s = token().split(".")
    assert code(bearer(f"{h}.{p[:-4]}AAAA.{s}")) == "invalid_token"
    for junk in ("not-a-jwt", "a.b.c", "x" * 9000):
        assert code(bearer(junk)) == "invalid_token"


def test_missing_expiry_is_rejected():
    import jwt as pyjwt

    from it_teams_bot.auth import ISSUER
    from tests.jwt_helpers import KID, PRIV
    t = pyjwt.encode({"iss": ISSUER, "aud": APP_ID, "serviceurl": SVC}, PRIV, algorithm="RS256",
                     headers={"kid": KID})
    assert code(bearer(t)) == "invalid_token"


@pytest.mark.parametrize("header", [None, "", "Bearer", "Bearer ", "Basic abc", "token abc"])
def test_missing_or_malformed_authorization_header(header):
    assert code(header) == "missing_token"


@pytest.mark.parametrize("claim", [None, "https://smba.trafficmanager.net/amer/",
                                   "https://evil.example/emea/", "not a url"])
def test_service_url_claim_must_match_the_activity(claim):
    assert code(bearer(token(serviceurl=claim))) == "service_url_mismatch"


def test_token_for_one_service_url_cannot_be_replayed_against_another():
    t = bearer(token(serviceurl="https://smba.trafficmanager.net/emea/"))
    assert code(t, service_url="https://smba.trafficmanager.net/amer/") == "service_url_mismatch"
    assert code(t, service_url="https://evil.example/") == "service_url_mismatch"


def test_jwks_outage_fails_closed_with_its_own_code():
    j = FakeJwks()
    j.fail = True
    assert code(bearer(token()), jwks=j) == "jwks_unavailable"


# ---- the key set client
def client(handler, now):
    return HttpJwks("https://login.botframework.com/v1/.well-known/keys",
                    httpx.Client(transport=httpx.MockTransport(handler)), clock=lambda: now[0])


def test_keys_are_cached_and_unknown_kid_refetch_is_rate_limited():
    calls, now = [], [1000.0]

    def h(req):
        calls.append(str(req.url))
        return httpx.Response(200, json={"keys": [jwk("a"), {"kty": "oct", "kid": "sym"}]})
    j = client(h, now)
    for _ in range(5):
        assert j.key_for("a")["kid"] == "a"
    assert len(calls) == 1 and j.key_for("sym") is None      # non-RSA keys are never used
    now[0] += 1
    assert j.key_for("rotated") is None and len(calls) == 1  # too soon
    now[0] += 40
    assert j.key_for("rotated") is None and len(calls) == 2  # one refetch allowed
    assert set(calls) == {"https://login.botframework.com/v1/.well-known/keys"}


def test_revoked_keys_stop_being_trusted_after_the_cache_expires():
    keys, now = {"v": [jwk("old")]}, [0.0]
    j = client(lambda r: httpx.Response(200, json={"keys": keys["v"]}), now)
    assert j.key_for("old")
    keys["v"] = []
    now[0] += 4000
    assert j.key_for("old") is None


@pytest.mark.parametrize("handler", [
    lambda r: httpx.Response(500), lambda r: httpx.Response(200, text="not json"),
    lambda r: httpx.Response(200, json={"nope": 1}),
    lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")),
])
def test_key_fetch_failures_fail_closed(handler):
    with pytest.raises(AuthFailed) as e:
        client(handler, [0.0]).key_for("a")
    assert e.value.code == "jwks_unavailable"
