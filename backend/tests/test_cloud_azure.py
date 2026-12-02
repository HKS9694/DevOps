import base64
import json

import httpx
import pytest

from app.cloud import azure as az
from app.cloud.azure import (
    COST_MANAGEMENT_READER,
    READER,
    SECURITY_READER,
    Assignment,
    AzureConfig,
    FakeAzureArm,
    HttpAzureArm,
    RoleDef,
    check_read_only,
)
from app.integrations import ProviderError

SUB = "11111111-1111-1111-1111-111111111111"
SUB2 = "22222222-2222-2222-2222-222222222222"
DIR = "33333333-3333-3333-3333-333333333333"
APP = "44444444-4444-4444-4444-444444444444"
OID = "55555555-5555-5555-5555-555555555555"
CONTRIB = "b24988ac-6180-42a0-ab88-20f7382dd24c"
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CUSTOM = "66666666-6666-6666-6666-666666666666"
SECRET = "super-secret-client-value-123"


def arm(assign, roles=None, **kw):
    return FakeAzureArm(assignments=assign, roles=roles or {}, **kw)


# ---------------------------------------------------------------- the read-only check
def test_reader_alone_or_with_the_other_two_read_roles_passes():
    assert check_read_only(arm({SUB: [READER]}), (SUB,)).ok
    assert check_read_only(arm({SUB: [SECURITY_READER]}), (SUB,)).ok
    r = check_read_only(arm({SUB: [READER, SECURITY_READER, COST_MANAGEMENT_READER]}), (SUB,))
    assert r.ok and r.violations == () and r.error is None


def test_a_known_read_role_is_never_looked_up_but_unknown_ones_are():
    a = arm({SUB: [READER, CUSTOM]}, {CUSTOM: RoleDef("Custom", actions=("Microsoft.Compute/virtualMachines/read",))})
    assert check_read_only(a, (SUB,)).ok
    assert a.calls == [f"assignments:{SUB}", f"role:{CUSTOM}"]


@pytest.mark.parametrize("role,expect", [
    (RoleDef("Contributor", actions=("*",), not_actions=("Microsoft.Authorization/*/Delete",)), "allows:*"),
    (RoleDef("Owner", actions=("*",)), "allows:*"),
    (RoleDef("VM writer", actions=("Microsoft.Compute/virtualMachines/write",)), "allows:Microsoft.Compute/virtualMachines/write"),
    (RoleDef("VM operator", actions=("Microsoft.Compute/virtualMachines/start/action",)), "allows:Microsoft.Compute/virtualMachines/start/action"),
    (RoleDef("Wildcard compute", actions=("Microsoft.Compute/*",)), "allows:Microsoft.Compute/*"),
    (RoleDef("Deleter", actions=("Microsoft.Storage/storageAccounts/delete",)), "allows:Microsoft.Storage/storageAccounts/delete"),
    (RoleDef("Blob reader", actions=("*/read",), data_actions=("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",)), "data_access"),
])
def test_a_role_that_can_change_or_read_data_is_rejected_with_the_reason(role, expect):
    r = check_read_only(arm({SUB: [READER, CUSTOM]}, {CUSTOM: role}), (SUB,))
    assert not r.ok and expect in r.violations and r.error is None


def test_a_custom_role_with_only_read_actions_passes_even_with_wildcards_before_read():
    role = RoleDef("Custom reader", actions=("*/read", "Microsoft.Authorization/*/read", "Microsoft.Compute/virtualMachines/read"))
    assert check_read_only(arm({SUB: [READER, CUSTOM]}, {CUSTOM: role}), (SUB,)).ok


def test_not_actions_cannot_make_a_wildcard_role_look_safe():
    role = RoleDef("Almost reader", actions=("*",), not_actions=("*/write", "*/delete", "*/action"))
    r = check_read_only(arm({SUB: [READER, CUSTOM]}, {CUSTOM: role}), (SUB,))
    assert not r.ok and "allows:*" in r.violations


@pytest.mark.parametrize("assign,err", [
    ({SUB: []}, "no_assignment"),
    ({}, "no_assignment"),
    ({SUB: [COST_MANAGEMENT_READER]}, "missing_reader"),         # nothing to scan with only the cost role
    ({SUB: [CUSTOM]}, "missing_reader"),
])
def test_missing_or_insufficient_access_is_an_error_not_a_pass(assign, err):
    r = check_read_only(arm(assign), (SUB,))
    assert not r.ok and r.error == err


def test_every_subscription_is_checked_and_one_bad_one_rejects_the_connection():
    r = check_read_only(arm({SUB: [READER], SUB2: [READER, CONTRIB]}, {CONTRIB: RoleDef("Contributor", actions=("*",))}), (SUB, SUB2))
    assert not r.ok and r.violations == ("allows:*",)
    assert check_read_only(arm({SUB: [READER]}), (SUB, SUB2)).error == "no_assignment"       # the second one has nothing


def test_a_role_we_cannot_read_fails_closed():
    r = check_read_only(arm({SUB: [READER, CUSTOM]}, {}), (SUB,))
    assert not r.ok and r.error == "azure_404:RoleDefinitionDoesNotExist"


@pytest.mark.parametrize("reason", ["timeout", "throttled", "azure_500", "azure_403:AuthorizationFailed", "auth_failed"])
def test_an_azure_failure_is_an_error_with_a_reason_code(reason):
    r = check_read_only(arm({SUB: [READER]}, fail=reason), (SUB,))
    assert not r.ok and r.error == reason


def test_too_many_assignments_is_refused():
    a = arm({SUB: [f"{i:08d}-0000-0000-0000-000000000000" for i in range(300)] + [READER]})
    assert check_read_only(a, (SUB,)).error == "too_many_assignments"


# ---------------------------------------------------------------- config checks
@pytest.mark.parametrize("kw,code", [
    (dict(directory_id="not a guid"), "invalid_config:directory_id"),
    (dict(client_id="nope"), "invalid_config:client_id"),
    (dict(client_secret=""), "invalid_config:client_secret"),
    (dict(subscription_ids=()), "invalid_config:subscription_ids"),
    (dict(subscription_ids=("x",)), "invalid_config:subscription_ids"),
    (dict(subscription_ids=tuple(f"{i:08d}-1111-1111-1111-111111111111" for i in range(6))), "invalid_config:subscription_ids"),
])
def test_config_is_validated_before_anything_is_sent(kw, code):
    cfg = dict(directory_id=DIR, client_id=APP, client_secret=SECRET, subscription_ids=(SUB,)) | kw
    with pytest.raises(ProviderError, match=code):
        HttpAzureArm(AzureConfig(**cfg))


def test_a_domain_is_accepted_as_the_directory_and_the_secret_is_not_in_the_repr():
    cfg = AzureConfig("contoso.onmicrosoft.com", APP, SECRET, (SUB,))
    cfg.validate()
    assert SECRET not in repr(cfg)


# ---------------------------------------------------------------- the HTTP client, against a fake server
def jwt(oid=OID):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{b({'alg': 'RS256'})}.{b({'oid': oid})}.sig"


class Server:
    def __init__(self, assignments=None, roles=None, token_status=200, fail_with=None, token=None):
        self.assignments = assignments if assignments is not None else {SUB: [READER]}
        self.roles, self.token_status, self.fail_with, self.token = roles or {}, token_status, fail_with, token or jwt()
        self.requests: list[httpx.Request] = []
        self.slept: list[float] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if req.url.host == "login.microsoftonline.com":
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "invalid_client", "error_description": SECRET})
            return httpx.Response(200, json={"access_token": self.token, "expires_in": 3600})
        if self.fail_with:
            return self.fail_with(req)
        path = req.url.path
        if path.endswith("/roleAssignments"):
            sub = path.split("/")[2]
            rows = [{"properties": {"roleDefinitionId": f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{r}",
                                    "scope": f"/subscriptions/{sub}"}} for r in self.assignments.get(sub, [])]
            return httpx.Response(200, json={"value": rows})
        if "/roleDefinitions/" in path:
            r = self.roles.get(path.rsplit("/", 1)[-1])
            if r is None:
                return httpx.Response(404, json={"error": {"code": "RoleDefinitionDoesNotExist"}})
            return httpx.Response(200, json={"properties": {"roleName": r.name, "permissions": [{"actions": list(r.actions), "notActions": list(r.not_actions),
                                                         "dataActions": list(r.data_actions), "notDataActions": []}]}})
        return httpx.Response(404, json={})


def client(server: Server, **kw):
    cfg = AzureConfig(DIR, APP, SECRET, (SUB,))
    return HttpAzureArm(cfg, client=httpx.Client(transport=httpx.MockTransport(server.handler)), sleep=server.slept.append, **kw)


def test_full_check_through_http_uses_only_the_two_microsoft_hosts_and_only_get_after_the_token():
    s = Server(assignments={SUB: [READER, CUSTOM]}, roles={CUSTOM: RoleDef("Custom", actions=("*/read",))})
    res = check_read_only(client(s), (SUB,))
    assert res.ok
    assert {r.url.host for r in s.requests} == {"login.microsoftonline.com", "management.azure.com"}
    assert [r.method for r in s.requests if r.url.host == "management.azure.com"] == ["GET"] * 2
    tok = s.requests[0]
    assert tok.method == "POST" and b"client_credentials" in tok.content and b"management.azure.com%2F.default" in tok.content
    assert s.requests[1].url.params["$filter"] == f"assignedTo('{OID}')"                    # asks about this app only


def test_the_token_is_reused_and_only_asked_for_again_after_a_401():
    calls = {"n": 0}

    def flaky(req):
        calls["n"] += 1
        return httpx.Response(401, json={}) if calls["n"] == 1 else httpx.Response(200, json={"value": []})

    s = Server(fail_with=flaky)
    c = client(s)
    assert c.role_assignments(SUB) == []
    assert sum(1 for r in s.requests if r.url.host == "login.microsoftonline.com") == 2    # first token, then a refresh after the 401


def test_the_app_object_id_comes_from_the_token_and_a_bad_token_is_refused():
    assert client(Server()).principal_id() == OID
    for bad in ("not-a-jwt", "a.b.c", jwt("not-a-guid")):
        with pytest.raises(ProviderError, match="auth_failed"):
            client(Server(token=bad)).principal_id()


@pytest.mark.parametrize("status,reason", [(401, "auth_failed"), (400, "auth_failed"), (500, "auth_failed")])
def test_a_refused_token_request_is_a_reason_code_and_never_echoes_the_response(status, reason):
    with pytest.raises(ProviderError) as e:
        client(Server(token_status=status)).role_assignments(SUB)
    assert str(e.value) == reason and SECRET not in str(e.value)


def test_throttling_honours_retry_after_then_gives_up():
    s = Server(fail_with=lambda r: httpx.Response(429, headers={"Retry-After": "3"}, json={}))
    with pytest.raises(ProviderError, match="throttled"):
        client(s).role_assignments(SUB)
    assert s.slept == [3.0, 3.0]
    s2 = Server(fail_with=lambda r: httpx.Response(429, headers={"Retry-After": "999"}, json={}))
    with pytest.raises(ProviderError, match="throttled"):
        client(s2).role_assignments(SUB)
    assert s2.slept == []                                                                   # too long to wait: fail at once


@pytest.mark.parametrize("make,reason", [
    (lambda r: httpx.Response(500, json={"error": {"code": "InternalServerError", "message": SECRET}}), "azure_500:InternalServerError"),
    (lambda r: httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}}), "azure_403:AuthorizationFailed"),
    (lambda r: httpx.Response(200, text="<html>not json</html>"), "invalid_response"),
    (lambda r: httpx.Response(200, json=["a", "list"]), "invalid_response"),
    (lambda r: httpx.Response(200, json={"value": [{"properties": {"roleDefinitionId": "garbage"}}]}), "invalid_response"),
])
def test_azure_errors_and_malformed_answers_become_short_codes_without_bodies(make, reason):
    with pytest.raises(ProviderError) as e:
        client(Server(fail_with=make)).role_assignments(SUB)
    assert str(e.value) == reason and SECRET not in str(e.value)


def test_timeouts_and_connection_errors_are_reason_codes():
    def boom(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": jwt(), "expires_in": 3600})
        raise httpx.ReadTimeout("slow", request=req)

    c = HttpAzureArm(AzureConfig(DIR, APP, SECRET, (SUB,)), client=httpx.Client(transport=httpx.MockTransport(boom)))
    with pytest.raises(ProviderError, match="timeout"):
        c.role_assignments(SUB)

    def down(req):
        raise httpx.ConnectError("nope", request=req)

    c2 = HttpAzureArm(AzureConfig(DIR, APP, SECRET, (SUB,)), client=httpx.Client(transport=httpx.MockTransport(down)))
    with pytest.raises(ProviderError, match="auth_unreachable"):
        c2.role_assignments(SUB)


def test_a_paging_link_that_leaves_the_management_host_is_refused():
    def evil(req):
        return httpx.Response(200, json={"value": [], "nextLink": "https://evil.example.com/steal"})

    with pytest.raises(ProviderError, match="invalid_paging_link"):
        client(Server(fail_with=evil)).role_assignments(SUB)


def test_paging_follows_links_on_the_management_host():
    page = {"n": 0}

    def paged(req):
        page["n"] += 1
        rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{READER}"
        body = {"value": [{"properties": {"roleDefinitionId": rid, "scope": "/"}}]}
        if page["n"] == 1:
            body["nextLink"] = "https://management.azure.com/next-page"
        return httpx.Response(200, json=body)

    assert [a.role_id for a in client(Server(fail_with=paged)).role_assignments(SUB)] == [READER, READER]


def test_a_hostile_subscription_id_never_reaches_a_url():
    with pytest.raises(ProviderError, match="invalid_subscription"):
        client(Server()).role_assignments("../../etc/passwd")
    with pytest.raises(ProviderError):
        client(Server()).role_definition(SUB, "x/../y")


def test_module_constants_are_the_documented_hosts_only():
    assert az.LOGIN == "https://login.microsoftonline.com" and az.ARM == "https://management.azure.com"
    assert Assignment(READER).role_id == READER
