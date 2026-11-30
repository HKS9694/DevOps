"""Real RS256 tokens signed with a test key, and a fake JWKS (no network)."""
import base64
import json
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.oidc import AuthError, OidcConfig, Verifier

ISS = "https://idp.example/realms/it"
AUD = "it-api"
KID = "k1"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIV_PEM = _KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
PUB_PEM = _KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
OTHER_PEM = _OTHER.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())


def _b64(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def jwk(kid: str = KID, key=_KEY) -> dict:
    nums = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": _b64(nums.n),
            "e": _b64(nums.e)}


class FakeJwks:
    def __init__(self, *keys: dict):
        self.keys = {k["kid"]: k for k in (keys or (jwk(),))}
        self.fail = False
        self.lookups: list[str] = []

    def key_for(self, kid: str):
        self.lookups.append(kid)
        if self.fail:
            raise AuthError(503, "jwks_unavailable")
        return self.keys.get(kid)


def verifier(jwks: FakeJwks | None = None, **cfg) -> Verifier:
    return Verifier(OidcConfig(ISS, AUD, "https://idp.example/certs", **cfg), jwks or FakeJwks())


def make_token(sub="sub-emp", email="emp@x.com", name="Emp", roles=None, iss=ISS, aud=AUD,
               exp_in=300, nbf_in=None, key=PRIV_PEM, kid=KID, alg="RS256",
               email_verified=True, auth_time=None, roles_claim="realm_access.roles", **extra):
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "sub": sub, "iat": now, "exp": now + exp_in,
              "email": email, "email_verified": email_verified, "name": name, **extra}
    if nbf_in is not None:
        claims["nbf"] = now + nbf_in
    if auth_time is not None:
        claims["auth_time"] = auth_time
    if roles is not None:
        node = claims
        parts = roles_claim.split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = roles
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid} if kid else {})


def bearer(token: str, tenant_id=None) -> dict:
    h = {"Authorization": f"Bearer {token}"}
    if tenant_id is not None:
        h["X-Tenant-Id"] = str(tenant_id)
    return h


def forged_none_token() -> str:
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    now = int(time.time())
    return (part({"alg": "none", "typ": "JWT", "kid": KID}) + "."
            + part({"iss": ISS, "aud": AUD, "sub": "evil", "exp": now + 300,
                    "email": "emp@x.com", "email_verified": True}) + ".")


def forged_hs256_token() -> str:
    """The classic algorithm-confusion attack, built by hand (PyJWT refuses to build it):
    an HS256 token whose HMAC key is the IdP's *public* key."""
    import hashlib
    import hmac

    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    now = int(time.time())
    signing_input = (part({"alg": "HS256", "typ": "JWT", "kid": KID}) + "."
                     + part({"iss": ISS, "aud": AUD, "sub": "evil", "exp": now + 300,
                             "email": "emp@x.com", "email_verified": True}))
    sig = hmac.new(PUB_PEM, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
