"""In-memory stand-in for Google's token endpoint + Directory API (httpx MockTransport).

It verifies the JWT assertion (RS256 signature + claims) and enforces scopes: a token only works
for endpoints its scopes allow, so least-privilege behaviour is actually tested.
"""
import base64
import json
import re
import time
from urllib.parse import unquote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from app.google import ALL_SCOPES, SCOPE_SECURITY, SCOPE_WRITE_MEMBERS, SCOPE_WRITE_USERS, TOKEN_URL

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEY_PEM = _KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()
EC_PEM = ec.generate_private_key(ec.SECP256R1()).private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()).decode()
SA = "it-helpdesk@my-project.iam.gserviceaccount.com"
ADMIN = "it-admin@corp.example"
UID_EMP, UID_BOSS, UID_ROOT = "1001", "1002", "1003"
G_FIN, G_HR = "gfin0001", "ghr00002"

READ_OK = {s for s in ALL_SCOPES}  # any scope may read
WRITE_MEMBERS = {SCOPE_WRITE_MEMBERS}
WRITE_USERS = {SCOPE_WRITE_USERS}


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeGoogle:
    def __init__(self):
        self.users = {
            UID_EMP: {"id": UID_EMP, "primaryEmail": "emp@x.com", "suspended": False},
            UID_BOSS: {"id": UID_BOSS, "primaryEmail": "boss@x.com", "suspended": False},
            UID_ROOT: {"id": UID_ROOT, "primaryEmail": "root@x.com", "suspended": False,
                       "isAdmin": True}}
        self.groups = {G_FIN: {"id": G_FIN, "email": "finance@x.com", "name": "Finance"},
                       G_HR: {"id": G_HR, "email": "hr@x.com", "name": "HR"}}
        self.members = {G_FIN: set(), G_HR: {UID_EMP}}
        self.requests: list[httpx.Request] = []
        self.issued: list[set[str]] = []        # scope sets of tokens issued
        self.tokens: dict[str, set[str]] = {}
        self.allowed_subjects = {ADMIN}
        self.subjects: list[str] = []
        self.granted = set(ALL_SCOPES)          # scopes the customer authorized in Admin console
        self.token_error: tuple[int, str] | None = None
        self.expires_in = 3600
        self.throttle_first = 0
        self.throttle_style = "429"             # "429" | "403rate"
        self.retry_after: str | None = "1"
        self.force: dict[str, tuple[int, str]] = {}   # "METHOD fragment" -> (status, reason)
        self.raise_on: str | None = None
        self.revoke_next_token = False
        self.page_size = 200

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def google_requests(self):
        return [r for r in self.requests if r.url.host == "admin.googleapis.com"]

    # ---- helpers
    @staticmethod
    def err(status, reason, msg="err"):
        return httpx.Response(status, json={"error": {
            "code": status, "message": msg, "errors": [{"reason": reason}]}})

    def find_user(self, key):
        key = unquote(key)
        return next((u for u in self.users.values() if key in (u["id"], u["primaryEmail"])), None)

    def find_group(self, key):
        key = unquote(key)
        return next((g for g in self.groups.values() if key in (g["id"], g["email"])), None)

    # ---- token endpoint
    def token(self, req):
        form = dict(p.split("=", 1) for p in req.content.decode().split("&"))
        assert unquote(form["grant_type"]) == "urn:ietf:params:oauth:grant-type:jwt-bearer"
        head, claims, sig = unquote(form["assertion"]).split(".")
        _KEY.public_key().verify(_unb64(sig), f"{head}.{claims}".encode(),
                                 padding.PKCS1v15(), hashes.SHA256())  # raises if invalid
        c = json.loads(_unb64(claims))
        assert c["iss"] == SA and c["aud"] == TOKEN_URL
        assert c["sub"] in self.allowed_subjects
        self.subjects.append(c["sub"])
        assert c["exp"] > c["iat"] and abs(c["iat"] - time.time()) < 60
        scopes = set(c["scope"].split())
        if self.token_error:
            status, code = self.token_error
            return httpx.Response(status, json={"error": code,
                                  "error_description": f"leaked {KEY_PEM[:40]}"})
        if not scopes <= self.granted:
            return httpx.Response(401, json={"error": "unauthorized_client",
                                             "error_description": "Client is unauthorized"})
        tok = f"gtok{len(self.tokens) + 1}"
        self.tokens[tok] = scopes
        self.issued.append(scopes)
        return httpx.Response(200, json={"access_token": tok, "expires_in": self.expires_in})

    # ---- routing
    def handle(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if self.raise_on == "timeout":
            raise httpx.ReadTimeout("t", request=req)
        if self.raise_on == "connect":
            raise httpx.ConnectError("c", request=req)
        if req.url.host == "oauth2.googleapis.com":
            assert str(req.url) == TOKEN_URL
            return self.token(req)
        assert req.url.host == "admin.googleapis.com", f"unexpected host {req.url.host}"
        tok = req.headers["Authorization"].removeprefix("Bearer ")
        if self.revoke_next_token or tok not in self.tokens:
            self.revoke_next_token = False
            return self.err(401, "authError")
        calls = self.google_requests()
        if len(calls) <= self.throttle_first:
            headers = {"Retry-After": self.retry_after} if self.retry_after else {}
            if self.throttle_style == "403rate":
                r = self.err(403, "rateLimitExceeded")
                r.headers.update(headers)
                return r
            return httpx.Response(429, headers=headers, json={"error": {"code": 429}})
        for key, (status, reason) in self.force.items():
            method, _, frag = key.partition(" ")
            if req.method == method and frag in str(req.url):
                return self.err(status, reason, f"leak {KEY_PEM[:40]}")
        return self.route(req, self.tokens[tok])

    def route(self, req, scopes):
        path = req.url.path.removeprefix("/admin/directory/v1")
        q = dict(req.url.params)
        write_users = bool(scopes & WRITE_USERS)
        write_members = bool(scopes & WRITE_MEMBERS)
        if req.method == "GET" and path == "/users":
            users = [{"id": u["id"], "isEnrolledIn2Sv": u.get("isEnrolledIn2Sv", False), "suspended": u.get("suspended", False)}
                     for u in self.users.values()] + getattr(self, "extra_users", [])
            start = int(q.get("pageToken", 0))
            body = {"users": users[start:start + self.page_size]}
            if start + self.page_size < len(users):
                body["nextPageToken"] = str(start + self.page_size)
            return httpx.Response(200, json=body)
        if req.method == "GET" and (u := re.fullmatch(r"/users/([^/]+)/tokens", path)):
            if SCOPE_SECURITY not in scopes:
                return self.err(403, "insufficientPermissions")
            if u.group(1) not in self.users:
                return self.err(404, "notFound")
            return httpx.Response(200, json={"items": getattr(self, "oauth_tokens", {}).get(u.group(1), [])})
        if req.method == "GET" and (u := re.fullmatch(r"/users/([^/]+)", path)):
            user = self.find_user(u.group(1))
            return httpx.Response(200, json=user) if user else self.err(404, "notFound")
        if req.method == "GET" and (g := re.fullmatch(r"/groups/([^/]+)", path)):
            grp = self.find_group(g.group(1))
            return httpx.Response(200, json=grp) if grp else self.err(404, "notFound")
        if req.method == "GET" and path == "/groups":
            mine = [g for gid, g in self.groups.items() if q["userKey"] in self.members[gid]]
            start = int(q.get("pageToken", 0))
            page = mine[start:start + self.page_size]
            body = {"groups": page}
            if start + self.page_size < len(mine):
                body["nextPageToken"] = str(start + self.page_size)
            return httpx.Response(200, json=body)
        if req.method == "POST" and (g := re.fullmatch(r"/groups/([^/]+)/members", path)):
            if not write_members:
                return self.err(403, "insufficientPermissions")
            grp = self.find_group(g.group(1))
            if not grp:
                return self.err(404, "notFound")
            user = next(u for u in self.users.values()
                        if u["primaryEmail"] == json.loads(req.content)["email"])
            if user["id"] in self.members[grp["id"]]:
                return self.err(409, "duplicate", "Member already exists.")
            self.members[grp["id"]].add(user["id"])
            return httpx.Response(200, json={"id": user["id"]})
        if req.method == "DELETE" and (g := re.fullmatch(
                r"/groups/([^/]+)/members/([^/]+)", path)):
            if not write_members:
                return self.err(403, "insufficientPermissions")
            grp = self.find_group(g.group(1))
            if not grp or g.group(2) not in self.members[grp["id"]]:
                return self.err(404, "notFound")
            self.members[grp["id"]].discard(g.group(2))
            return httpx.Response(204)
        if req.method == "POST" and (u := re.fullmatch(r"/users/([^/]+)/signOut", path)):
            if SCOPE_SECURITY not in scopes:
                return self.err(403, "insufficientPermissions")
            self.signed_out = getattr(self, "signed_out", []) + [u.group(1)]
            return httpx.Response(204)
        if req.method == "PATCH" and (u := re.fullmatch(r"/users/([^/]+)", path)):
            if not write_users:
                return self.err(403, "insufficientPermissions")
            self.users[u.group(1)]["suspended"] = json.loads(req.content)["suspended"]
            return httpx.Response(200, json=self.users[u.group(1)])
        return self.err(404, "notFound")
