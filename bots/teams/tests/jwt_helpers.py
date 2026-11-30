"""Real RS256 tokens signed with a test key, shaped like the Bot Framework service's."""
import base64
import hashlib
import hmac
import json
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from it_teams_bot.auth import ISSUER, AuthFailed

APP_ID = "22222222-2222-2222-2222-222222222222"
SVC = "https://smba.trafficmanager.net/emea/"
KID = "bf-key-1"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIV = _KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
PUB = _KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)
OTHER_PRIV = _OTHER.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())


def _b64(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def jwk(kid: str = KID, key=_KEY) -> dict:
    nums = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "kid": kid, "n": _b64(nums.n), "e": _b64(nums.e)}


class FakeJwks:
    def __init__(self, *keys: dict):
        self.keys = {k["kid"]: k for k in (keys or (jwk(),))}
        self.fail = False

    def key_for(self, kid: str):
        if self.fail:
            raise AuthFailed("jwks_unavailable")
        return self.keys.get(kid)


def token(app_id=APP_ID, iss=ISSUER, aud=None, serviceurl=SVC, exp_in=300, nbf_in=None,
          key=PRIV, kid=KID, alg="RS256", **extra) -> str:
    now = int(time.time())
    claims = {"iss": iss, "aud": aud or app_id, "iat": now, "exp": now + exp_in, **extra}
    if serviceurl is not None:
        claims["serviceurl"] = serviceurl
    if nbf_in is not None:
        claims["nbf"] = now + nbf_in
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid} if kid else {})


def bearer(t: str) -> str:
    return f"Bearer {t}"


def _part(d) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def forged_none() -> str:
    now = int(time.time())
    return (_part({"alg": "none", "typ": "JWT", "kid": KID}) + "."
            + _part({"iss": ISSUER, "aud": APP_ID, "exp": now + 300, "serviceurl": SVC}) + ".")


def forged_hs256() -> str:
    """Algorithm confusion: an HS256 token whose HMAC key is the public key (built by hand)."""
    now = int(time.time())
    signing = (_part({"alg": "HS256", "typ": "JWT", "kid": KID}) + "."
               + _part({"iss": ISSUER, "aud": APP_ID, "exp": now + 300, "serviceurl": SVC}))
    sig = hmac.new(PUB, signing.encode(), hashlib.sha256).digest()
    return signing + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
