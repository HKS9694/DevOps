from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.integrations import ProviderError
from app.keys import privilege as P
from app.keys.records import mask
from app.watchdog.aws import AwsError, BotoSession
from tests.fake_google import ADMIN as G_ADMIN
from tests.fake_google import KEY_PEM, SA, UID_EMP, UID_ROOT, FakeGoogle
from tests.test_google import make as make_google
from tests.test_m365 import make as make_m365


# ---- privilege rules
def test_mask_never_keeps_the_whole_identifier():
    assert mask("AKIAIOSFODNN7EXAMPLE") == "AKIA...MPLE" and mask("abc12345") == "...2345"


def test_aws_privilege():
    assert P.aws_privilege(["AdministratorAccess"], []) == ("admin", "AdministratorAccess")
    star = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert P.aws_privilege([], [star])[0] == "admin"
    svc = {"Statement": {"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}}
    assert P.aws_privilege([], [svc]) == ("broad", "s3:* on all resources")
    assert P.aws_privilege(["AmazonEC2FullAccess"], []) == ("broad", "AmazonEC2FullAccess")
    scoped = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}]}
    deny = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert P.aws_privilege(["ReadOnlyAccess"], [scoped, deny]) == ("normal", "")


def test_m365_privilege_counts_only_application_permissions_on_graph():
    req = lambda t, i: [{"resourceAppId": P.GRAPH_APP, "resourceAccess": [{"id": i, "type": t}]}]  # noqa: E731
    assert P.m365_privilege(req("Role", "19dbc75e-c2e2-444c-a770-ec69d8559fc7")) == ("admin", "Directory.ReadWrite.All")
    assert P.m365_privilege(req("Role", "E2A3A72E-5F79-4C64-B1B1-878B674786C9"))[0] == "broad"
    assert P.m365_privilege(req("Scope", "19dbc75e-c2e2-444c-a770-ec69d8559fc7")) == ("normal", "")     # delegated: needs a signed-in user
    assert P.m365_privilege([{"resourceAppId": "other", "resourceAccess": [{"id": "19dbc75e-c2e2-444c-a770-ec69d8559fc7", "type": "Role"}]}]) == ("normal", "")
    assert P.m365_privilege([None, "x"]) == ("normal", "")


def test_google_privilege():
    assert P.google_privilege(["https://www.googleapis.com/auth/admin.directory.user"])[0] == "admin"
    assert P.google_privilege(["https://www.googleapis.com/auth/admin.directory.user.readonly"]) == ("normal", "")
    assert P.google_privilege(["https://mail.google.com/"]) == ("broad", "full Gmail access")


# ---- AWS (boto session over a fake IAM client)
class FakeIam:
    def __init__(self, fail=None):
        self.fail = fail

    def get_paginator(self, name):
        assert name == "list_users"
        return SimpleNamespace(paginate=lambda: [{"Users": [{"UserName": "deploy-bot"}, {"UserName": "nokeys"}]}])

    def list_access_keys(self, UserName):  # noqa: N803
        if self.fail:
            raise self.fail
        return {"AccessKeyMetadata": [] if UserName == "nokeys" else [
            {"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active", "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc)},
            {"AccessKeyId": "AKIAI44QH8DHBEXAMPLE", "Status": "Inactive", "CreateDate": datetime(2024, 1, 1, tzinfo=timezone.utc)}]}

    def list_attached_user_policies(self, UserName):  # noqa: N803
        return {"AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}

    def get_policy(self, PolicyArn):  # noqa: N803
        return {"Policy": {"DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):  # noqa: N803
        return {"PolicyVersion": {"Document": {"Statement": []}}}

    def list_user_policies(self, UserName):  # noqa: N803
        return {"PolicyNames": []}

    def list_groups_for_user(self, UserName):  # noqa: N803
        return {"Groups": []}

    def get_access_key_last_used(self, AccessKeyId):  # noqa: N803
        return {"AccessKeyLastUsed": {"LastUsedDate": datetime(2026, 11, 29, tzinfo=timezone.utc)}} if AccessKeyId.endswith("MPLE") and "I44" not in AccessKeyId else {"AccessKeyLastUsed": {}}


def test_aws_keys_are_listed_masked_with_privilege_and_never_expose_the_full_id():
    keys = BotoSession("arn:aws:iam::123456789012:role/Watch", FakeIam()).iam_keys()
    assert [(k.label, k.name, k.kind, k.privilege, k.active) for k in keys] == [
        ("AKIA...MPLE", "deploy-bot", "access_key", "admin", True), ("AKIA...MPLE", "deploy-bot", "access_key", "admin", False)]
    assert keys[0].last_used and keys[1].last_used is None
    assert all("IOSFODNN7" not in repr(k.label) and "I44QH8DH" not in k.label for k in keys)


@pytest.mark.parametrize("exc,reason", [(KeyError("x"), "invalid_response")])
def test_aws_malformed_response_is_a_reason_code(exc, reason):
    with pytest.raises(AwsError) as e:
        BotoSession("arn:aws:iam::1:role/W", FakeIam(fail=exc)).iam_keys()
    assert e.value.reason == reason


# ---- Microsoft 365
APP = {"id": "cccccccc-0000-0000-0000-000000000001", "displayName": "Zapier connector",
       "passwordCredentials": [{"keyId": "dddddddd-0000-0000-0000-00000000aaaa", "startDateTime": "2026-06-01T00:00:00Z", "secretText": None}],
       "keyCredentials": [{"keyId": "dddddddd-0000-0000-0000-00000000bbbb", "startDateTime": "2025-01-01T00:00:00Z"}],
       "requiredResourceAccess": [{"resourceAppId": P.GRAPH_APP, "resourceAccess": [{"id": "19dbc75e-c2e2-444c-a770-ec69d8559fc7", "type": "Role"}]}]}


def test_m365_lists_credentials_with_dates_and_privilege_and_asks_only_for_needed_fields():
    p, g, _ = make_m365()
    g.apps = [APP]
    keys = p.list_app_credentials()
    assert len(keys) == 2 and {k.kind for k in keys} == {"app_credential"}
    assert keys[0].created == datetime(2026, 6, 1, tzinfo=timezone.utc) and keys[0].last_used is None
    assert keys[0].privilege == "admin" and keys[0].name == "Zapier connector" and keys[0].label == "dddd...aaaa"
    req = [r for r in g.requests if r.url.path.endswith("/applications")][0]
    assert "secretText" not in str(req.url) and req.method == "GET"


def test_m365_paging_stays_on_the_graph_host_and_failures_are_reason_codes():
    p, g, _ = make_m365()
    g.apps = [dict(APP, id=f"{i:08d}-0000-0000-0000-000000000001") for i in range(5)]
    g.page_size = 2
    assert len(p.list_app_credentials()) == 10
    g.bad_next_link = True
    with pytest.raises(ProviderError, match="invalid_paging_link"):
        p.list_app_credentials()
    g.bad_next_link = False
    g.force["GET /applications"] = 403
    with pytest.raises(ProviderError) as e:
        p.list_app_credentials()
    assert "super-secret" not in str(e.value)


# ---- Google
def test_google_groups_one_record_per_app_with_the_union_of_scopes():
    f = FakeGoogle()
    f.oauth_tokens = {UID_EMP: [{"clientId": "1234567890-abc.apps.googleusercontent.com", "displayText": "Mail merge", "scopes": ["https://mail.google.com/"]}],
                      UID_ROOT: [{"clientId": "1234567890-abc.apps.googleusercontent.com", "displayText": "Mail merge", "scopes": ["openid"]}]}
    p, f, _ = make_google(f)
    keys = p.list_oauth_apps()
    assert len(keys) == 1 and keys[0].kind == "oauth_app" and keys[0].privilege == "broad" and keys[0].name == "Mail merge"
    assert keys[0].label.startswith("1234...") and keys[0].last_used is None
    assert all(r.method == "GET" for r in f.google_requests())


def test_google_without_the_security_scope_or_when_unavailable_is_a_reason_code():
    f = FakeGoogle()
    f.force["GET /tokens"] = (403, "insufficientPermissions")
    p, f, _ = make_google(f)
    with pytest.raises(ProviderError) as e:
        p.list_oauth_apps()
    assert KEY_PEM[:30] not in str(e.value) and SA not in str(e.value) and G_ADMIN not in str(e.value)
