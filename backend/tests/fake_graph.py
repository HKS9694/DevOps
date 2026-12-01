"""In-memory stand-in for Microsoft Graph + the login endpoint, as an httpx MockTransport."""
import json
import re

import httpx

DIR = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"
SECRET = "super-secret-client-secret"
UID_EMP = "aaaaaaaa-0000-0000-0000-000000000001"
UID_BOSS = "aaaaaaaa-0000-0000-0000-000000000002"
G_FIN = "bbbbbbbb-0000-0000-0000-000000000001"
G_HR = "bbbbbbbb-0000-0000-0000-000000000002"


class FakeGraph:
    def __init__(self):
        self.users = {UID_EMP: {"id": UID_EMP, "userPrincipalName": "emp@x.com",
                                "mail": "emp@x.com", "accountEnabled": True},
                      UID_BOSS: {"id": UID_BOSS, "userPrincipalName": "boss@x.com",
                                 "mail": "boss@x.com", "accountEnabled": True}}
        self.groups = {G_FIN: "Finance", G_HR: "HR"}
        self.members = {G_FIN: set(), G_HR: {UID_EMP}}
        self.requests: list[httpx.Request] = []
        self.token_status = 200
        self.token_calls = 0
        self.expires_in = 3600
        self.throttle_first = 0          # answer the first N Graph calls with 429
        self.retry_after = "1"
        self.force: dict[str, int] = {}  # "METHOD substring" -> status
        self.raise_on: str | None = None  # "timeout" | "connect"
        self.revoke_next_token = False   # next Graph call gets 401
        self.page_size = 100
        self.bad_next_link = False

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    # ---- routing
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
                                      "error_description": f"bad secret {SECRET}"})
            return httpx.Response(200, json={"access_token": f"tok{self.token_calls}",
                                             "expires_in": self.expires_in})
        assert req.url.host == "graph.microsoft.com", f"unexpected host {req.url.host}"
        if self.revoke_next_token:
            self.revoke_next_token = False
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken"}})
        graph_calls = [r for r in self.requests if r.url.host == "graph.microsoft.com"]
        if len(graph_calls) <= self.throttle_first:
            return httpx.Response(429, headers={"Retry-After": self.retry_after},
                                  json={"error": {"code": "TooManyRequests"}})
        for key, status in self.force.items():
            method, _, frag = key.partition(" ")
            if req.method == method and frag in str(req.url):
                return httpx.Response(status, json={"error": {
                    "code": "Authorization_RequestDenied", "message": f"leak {SECRET}"}})
        return self.route(req)

    def route(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.removeprefix("/v1.0")
        q = dict(req.url.params)
        if req.method == "GET" and path == "/users":
            m = re.search(r"userPrincipalName eq '([^']*)' or mail eq '([^']*)'", q["$filter"])
            hits = [u for u in self.users.values()
                    if u["userPrincipalName"] == m.group(1) or u["mail"] == m.group(2)]
            return httpx.Response(200, json={"value": hits})
        if req.method == "GET" and path == "/applications":
            apps = getattr(self, "apps", [])
            skip = int(q.get("skip", 0))
            body = {"value": apps[skip: skip + self.page_size]}
            if skip + self.page_size < len(apps):
                body["@odata.nextLink"] = ("https://evil.example.com/steal" if self.bad_next_link else
                                           f"https://graph.microsoft.com/v1.0{path}?skip={skip + self.page_size}")
            return httpx.Response(200, json=body)
        if req.method == "GET" and path == "/reports/authenticationMethods/userRegistrationDetails":
            rows = [{"isMfaRegistered": u.get("mfa", False)} for u in self.users.values()] + getattr(self, "extra_mfa_rows", [])
            skip = int(q.get("skip", 0))
            chunk = rows[skip: skip + self.page_size]
            body = {"value": chunk}
            if skip + self.page_size < len(rows):
                body["@odata.nextLink"] = ("https://evil.example.com/steal" if self.bad_next_link else
                                           f"https://graph.microsoft.com/v1.0{path}?skip={skip + self.page_size}")
            return httpx.Response(200, json=body)
        if req.method == "GET" and (g := re.fullmatch(r"/groups/([^/]+)", path)):
            if g.group(1) not in self.groups:
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}})
            return httpx.Response(200, json={"id": g.group(1),
                                             "displayName": self.groups[g.group(1)]})
        if req.method == "GET" and (g := re.fullmatch(r"/users/([^/]+)/memberOf/microsoft.graph.group",
                                                      path)):
            mine = [{"id": gid, "displayName": n} for gid, n in self.groups.items()
                    if g.group(1) in self.members.get(gid, set())]
            return self.page(mine, int(q.get("skip", 0)), g.group(1))
        if req.method == "POST" and (g := re.fullmatch(r"/groups/([^/]+)/members/\$ref", path)):
            uid = json.loads(req.content)["@odata.id"].rsplit("/", 1)[1]
            if uid in self.members[g.group(1)]:
                return httpx.Response(400, json={"error": {
                    "code": "Request_BadRequest",
                    "message": "One or more added object references already exist"}})
            self.members[g.group(1)].add(uid)
            return httpx.Response(204)
        if req.method == "DELETE" and (g := re.fullmatch(
                r"/groups/([^/]+)/members/([^/]+)/\$ref", path)):
            if g.group(2) not in self.members.get(g.group(1), set()):
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}})
            self.members[g.group(1)].discard(g.group(2))
            return httpx.Response(204)
        if req.method == "POST" and (u := re.fullmatch(r"/users/([^/]+)/revokeSignInSessions", path)):
            self.revoked = getattr(self, "revoked", []) + [u.group(1)]
            return httpx.Response(200, json={"value": True})
        if req.method == "PATCH" and (u := re.fullmatch(r"/users/([^/]+)", path)):
            self.users[u.group(1)]["accountEnabled"] = json.loads(req.content)["accountEnabled"]
            return httpx.Response(204)
        return httpx.Response(404, json={"error": {"code": "NotFound"}})

    def page(self, items, skip, uid):
        chunk = items[skip: skip + self.page_size]
        body = {"value": chunk}
        if skip + self.page_size < len(items):
            nxt = ("https://evil.example.com/steal" if self.bad_next_link else
                   f"https://graph.microsoft.com/v1.0/users/{uid}/memberOf/microsoft.graph.group"
                   f"?skip={skip + self.page_size}")
            body["@odata.nextLink"] = nxt
        return httpx.Response(200, json=body)

    def graph_requests(self):
        return [r for r in self.requests if r.url.host == "graph.microsoft.com"]
