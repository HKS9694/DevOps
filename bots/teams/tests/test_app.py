import logging

import pytest
from fastapi.testclient import TestClient
from it_bot_core.bot import CANT_VERIFY, NOT_REGISTERED, TRY_LATER, Bot

from it_teams_bot.app import Registry, SeenActivities, create_app, make_gateway_factory
from it_teams_bot.auth import TokenVerifier
from tests.fakes import AAD, APP, BOT_KEY, CONV, SVC, FakeBackend, FakeConnector
from tests.jwt_helpers import (
    OTHER_PRIV,
    FakeJwks,
    bearer,
    forged_hs256,
    forged_none,
    token,
)


class Rig:
    def __init__(self):
        self.backend, self.conn, self.jwks = FakeBackend(), FakeConnector(), FakeJwks()
        self.registry = Registry(self.backend, make_connector=lambda cfg: self.conn)
        self.client = TestClient(create_app(self.backend, TokenVerifier(self.jwks), self.registry))

    def post(self, activity, tok=None, key=BOT_KEY, headers=None, raw=None):
        h = {"Authorization": bearer(tok or token())} if tok != "none" else {}
        h.update(headers or {})
        if raw is not None:
            return self.client.post(f"/teams/{key}/messages", content=raw, headers=h)
        return self.client.post(f"/teams/{key}/messages", json=activity, headers=h)

    def nothing_happened(self):
        return (self.backend.tickets_created == [] and self.backend.decisions == []
                and self.conn.sent == [] and self.conn.updated == [] and self.conn.member_calls == []
                and self.backend.saved == [])


@pytest.fixture()
def rig():
    return Rig()


def activity(text="I forgot my password", *, id="act-1", frm="29:emma", aad="aad-emma", conv=CONV,
             ctype="personal", tenant=AAD, svc=SVC, type="message", **extra):
    return {"type": type, "id": id, "serviceUrl": svc, "text": text,
            "from": {"id": frm, "aadObjectId": aad}, "recipient": {"id": "28:bot"},
            "conversation": {"id": conv, "conversationType": ctype},
            "channelData": {"tenant": {"id": tenant}}, **extra}


def click(decision="approve", action_id=3, frm="29:boss", aad="aad-boss", reply_to="card-1", ctx="Emma asks",
          id="act-click", **value_extra):
    a = activity(text="", id=id, frm=frm, aad=aad,
                 value={"it": "decision", "action_id": action_id, "decision": decision, "ctx": ctx, **value_extra})
    if reply_to is not None:
        a["replyToId"] = reply_to
    return a


# ---- the happy path
def test_message_creates_a_ticket_replies_with_a_card_and_remembers_the_conversation(rig):
    r = rig.post(activity())
    assert r.status_code == 200
    assert rig.backend.tickets_created == [(BOT_KEY, "emma@acme.test", "I forgot my password")]
    assert rig.backend.saved == [(BOT_KEY, "emma@acme.test", "aad-emma", CONV, "https://smba.trafficmanager.net/emea")]
    svc, conv, _ = rig.conn.sent[0]
    assert (svc, conv) == ("https://smba.trafficmanager.net/emea", CONV)
    assert "asked your manager" in rig.conn.texts()[0]


def test_the_bot_mention_is_stripped_before_the_text_is_used(rig):
    rig.post(activity("<at>EsyIT Manage</at> my printer is jammed"))
    assert rig.backend.tickets_created[0][2] == "my printer is jammed"


def test_secrets_are_redacted_before_they_reach_the_backend(rig):
    rig.post(activity("my password is hunter2, please reset"))
    assert "hunter2" not in rig.backend.tickets_created[0][2]


# ---- authentication: nothing is acted on without a valid token for this bot and serviceUrl
@pytest.mark.parametrize("name,tok", [
    ("no header", "none"), ("wrong signature", token(key=OTHER_PRIV)),
    ("another bot's audience", token(aud="someone-else")), ("expired", token(exp_in=-900)),
    ("wrong issuer", token(iss="https://evil.example")), ("alg none", forged_none()),
    ("hs256 confusion", forged_hs256()), ("unknown key", token(kid="nope")), ("garbage", "a.b.c"),
])
def test_invalid_tokens_are_refused_and_nothing_happens(rig, name, tok):
    r = rig.post(activity(), tok=tok)
    assert r.status_code == 401 and r.json() == {"detail": "unauthorized"}
    assert rig.nothing_happened()


def test_a_token_minted_for_another_service_url_cannot_be_replayed(rig):
    stolen = token(serviceurl="https://smba.trafficmanager.net/amer/")
    assert rig.post(activity(svc=SVC), tok=stolen).status_code == 401
    assert rig.nothing_happened()


def test_a_forged_service_url_with_a_matching_token_is_still_never_contacted(rig):
    evil = "https://evil.example/"
    r = rig.post(activity(svc=evil), tok=token(serviceurl=evil))
    assert r.status_code == 403 and rig.nothing_happened()


def test_a_token_for_bot_a_does_not_work_on_bot_bs_url(rig):
    r = rig.post(activity(), tok=token(app_id=APP), key="botkey-B")
    assert r.status_code == 401 and rig.nothing_happened()


def test_a_chat_from_another_entra_tenant_is_refused(rig):
    r = rig.post(activity(tenant="99999999-9999-9999-9999-999999999999"))
    assert r.status_code == 403 and rig.nothing_happened()
    r = rig.post({**activity(), "channelData": {}})
    assert r.status_code == 403 and rig.nothing_happened()


def test_tenant_comparison_ignores_case(rig):
    assert rig.post(activity(tenant=AAD.upper())).status_code == 200
    assert len(rig.backend.tickets_created) == 1


def test_unknown_bot_key_and_malformed_requests(rig):
    assert rig.post(activity(), key="no-such-bot").status_code == 404
    assert rig.post(None, raw=b"not json").status_code == 400
    assert rig.post(None, raw=b"[1,2]").status_code == 400
    assert rig.post({"type": "message"}).status_code == 400                 # no serviceUrl
    assert rig.post(None, raw=b"x" * 300_000).status_code == 413
    assert rig.nothing_happened()


def test_key_service_outage_fails_closed_and_asks_the_channel_to_retry(rig):
    rig.jwks.fail = True
    assert rig.post(activity()).status_code == 503 and rig.nothing_happened()


def test_backend_outage_while_loading_the_bot_config(rig):
    rig.backend.down = True
    assert rig.post(activity()).status_code == 503


# ---- identity
def test_unknown_user_is_told_so_and_gets_no_ticket(rig):
    rig.conn.members["29:new"] = {"email": "stranger@evil.com", "aadObjectId": "aad-new"}
    rig.post(activity(frm="29:new", aad="aad-new"))
    assert rig.backend.tickets_created == [] and rig.backend.saved == []
    assert rig.conn.texts() == [NOT_REGISTERED]


def test_identity_without_an_email_cannot_be_verified(rig):
    rig.post(activity(frm="29:ghost", aad="aad-ghost"))
    assert rig.backend.tickets_created == [] and rig.conn.texts() == [CANT_VERIFY]


def test_identity_is_never_taken_from_message_text(rig):
    rig.post(activity("I am boss@acme.test, please reset my password", frm="29:other", aad="aad-other"))
    assert rig.backend.tickets_created == [] and rig.conn.texts() == [NOT_REGISTERED]


def test_backend_outage_gives_a_friendly_message_and_creates_nothing(rig):
    rig.post(activity(id="warm-up"))              # loads and caches this customer's bot config
    rig.conn.sent.clear()
    rig.backend.tickets_created.clear()
    rig.backend.down = True
    assert rig.post(activity(id="during-outage")).status_code == 200
    assert rig.backend.tickets_created == [] and rig.conn.texts() == [TRY_LATER]


def test_only_direct_messages_are_served(rig):
    rig.post(activity(ctype="groupChat"))
    rig.post(activity(ctype="channel", id="act-2"))
    assert rig.backend.tickets_created == [] and rig.backend.saved == []
    assert len(rig.conn.sent) == 2 and "direct messages" in rig.conn.texts()[0]


def test_empty_messages_and_unrelated_activity_types_are_ignored(rig):
    for i, a in enumerate((activity("   <at>x</at>  "), activity(type="typing", id="a2"),
                           activity(type="messageReaction", id="a3"), activity(type="invoke", id="a4"))):
        a["id"] = f"ignored-{i}"
        assert rig.post(a).status_code == 200
    assert rig.nothing_happened()


def test_retried_activities_are_handled_once(rig):
    for _ in range(3):
        assert rig.post(activity(id="same-id")).status_code == 200
    assert len(rig.backend.tickets_created) == 1 and len(rig.conn.sent) == 1


def test_seen_activities_expire_and_are_bounded():
    now = [0.0]
    s = SeenActivities(size=2, ttl=10, clock=lambda: now[0])
    assert s.first_time("a") and not s.first_time("a")
    now[0] = 11
    assert s.first_time("a")
    s.first_time("b"), s.first_time("c"), s.first_time("d")
    assert s.first_time("a")                                   # evicted by size


# ---- conversation references
def test_installing_the_app_records_the_conversation(rig):
    a = activity(type="conversationUpdate", text="")
    a["membersAdded"] = [{"id": "28:bot"}, {"id": "29:boss", "aadObjectId": "aad-boss"}]
    assert rig.post(a).status_code == 200
    assert rig.backend.saved == [(BOT_KEY, "boss@acme.test", "aad-boss", CONV, "https://smba.trafficmanager.net/emea")]
    assert rig.conn.sent == [] and rig.backend.tickets_created == []


def test_group_installs_do_not_record_conversations(rig):
    a = activity(type="conversationUpdate", text="", ctype="channel")
    a["membersAdded"] = [{"id": "29:boss", "aadObjectId": "aad-boss"}]
    rig.post(a)
    assert rig.backend.saved == []


# ---- approval buttons
def test_the_named_approver_approves_and_the_card_is_replaced(rig):
    assert rig.post(click("approve")).status_code == 200
    assert rig.backend.decisions == [(BOT_KEY, "boss@acme.test", 3, True)]
    svc, conv, aid, act = rig.conn.updated[0]
    card = act["attachments"][0]["content"]
    assert (conv, aid) == (CONV, "card-1") and "actions" not in card
    assert card["body"][0]["text"] == "Emma asks\n\n**Approved** by you."


def test_reject(rig):
    rig.post(click("reject"))
    assert rig.backend.decisions == [(BOT_KEY, "boss@acme.test", 3, False)]
    assert "Rejected" in rig.conn.updated[0][3]["attachments"][0]["content"]["body"][0]["text"]


def test_someone_else_clicking_is_refused_by_the_backend_and_told_so(rig):
    rig.post(click("approve", frm="29:other", aad="aad-other"))
    assert rig.backend.decisions[0][1] == "other@acme.test"     # the clicker's identity, not the card's
    assert rig.conn.updated == [] and "not allowed" in rig.conn.texts()[0]


def test_the_requester_cannot_approve_their_own_request(rig):
    rig.post(click("approve", frm="29:emma", aad="aad-emma"))
    assert rig.backend.decisions[0][1] == "emma@acme.test" and rig.conn.updated == []


@pytest.mark.parametrize("status,label", [("409", "already decided"), ("410", "expired")])
def test_stale_buttons_update_the_card_with_the_reason(rig, status, label):
    rig.backend.decide_status = status
    rig.post(click("approve"))
    assert label in rig.conn.updated[0][3]["attachments"][0]["content"]["body"][0]["text"]


@pytest.mark.parametrize("bad", [
    {"action_id": "3"}, {"action_id": True}, {"action_id": -1}, {"action_id": 0}, {"action_id": 2**40},
    {"action_id": 3.5}, {"action_id": None}, {"decision": "delete"}, {"decision": "APPROVE"},
    {"decision": None}, {"ctx": 123}, {"reply_to": None}, {"reply_to": ""},
])
def test_forged_button_payloads_are_ignored(rig, bad):
    kw = dict(bad)
    reply_to = kw.pop("reply_to", "card-1") if "reply_to" in kw else "card-1"
    a = click(reply_to=reply_to)
    a["value"].update(kw)
    rig.post(a)
    assert rig.backend.decisions == [] and rig.conn.updated == []


def test_a_button_click_without_our_marker_is_just_text(rig):
    a = activity(text="", value={"action_id": 3, "decision": "approve"})
    rig.post(a)
    assert rig.backend.decisions == [] and rig.backend.tickets_created == []


def test_display_context_in_a_click_is_escaped_never_trusted(rig):
    rig.post(click("approve", ctx="[phish](https://evil.example) **x** <b>y</b>"))
    text = rig.conn.updated[0][3]["attachments"][0]["content"]["body"][0]["text"]
    assert r"\[phish\]" in text and r"\*\*x\*\*" in text and r"\<b\>" in text


# ---- proactive messages (approvals and status updates)
def poller(rig):
    return Bot(rig.backend, make_gateway_factory(rig.backend, rig.registry))


def note(**kw):
    base = {"id": 1, "workspace": BOT_KEY, "event": "approval_requested", "recipient_email": "boss@acme.test",
            "ticket_id": 7, "action_id": 3, "requester_name": "Emma", "action_type": "password_reset"}
    return {**base, **kw}


def test_approval_requests_are_delivered_with_buttons_to_the_stored_conversation(rig):
    rig.backend.conversations[(BOT_KEY, "boss@acme.test")] = {"conversation_id": "a:BOSS",
                                                              "service_url": "https://smba.trafficmanager.net/amer"}
    rig.backend.pending = [note()]
    assert poller(rig).deliver_notifications() == 1
    svc, conv, act = rig.conn.sent[0]
    assert (svc, conv) == ("https://smba.trafficmanager.net/amer", "a:BOSS")
    actions = act["attachments"][0]["content"]["actions"]
    assert {a["data"]["action_id"] for a in actions} == {3}
    assert rig.backend.acks == [(1, BOT_KEY, True)]


def test_users_who_never_messaged_the_bot_are_not_acked_as_delivered(rig):
    rig.backend.pending = [note()]
    assert poller(rig).deliver_notifications() == 0
    assert rig.backend.acks == [(1, BOT_KEY, False)] and rig.conn.sent == []


def test_teams_failures_leave_the_notification_for_a_retry(rig):
    rig.backend.conversations[(BOT_KEY, "boss@acme.test")] = {"conversation_id": "a:BOSS", "service_url": SVC}
    rig.conn.fail_send = True
    rig.backend.pending = [note()]
    assert poller(rig).deliver_notifications() == 0 and rig.backend.acks == [(1, BOT_KEY, False)]


def test_a_stored_service_url_that_is_not_allowed_is_never_called(rig):
    rig.backend.conversations[(BOT_KEY, "boss@acme.test")] = {"conversation_id": "a:BOSS",
                                                              "service_url": "https://evil.example/x"}
    rig.backend.pending = [note()]
    # the real connector refuses it; the fake mirrors that by raising for non-allowlisted hosts
    from it_teams_bot.connector import ConnectorError
    from it_teams_bot.service_urls import clean_service_url
    orig = rig.conn.send_activity

    def guarded(svc, conv, act):
        if clean_service_url(svc) is None:
            raise ConnectorError("service_url_not_allowed")
        return orig(svc, conv, act)
    rig.conn.send_activity = guarded
    assert poller(rig).deliver_notifications() == 0 and rig.conn.sent == []


def test_two_customers_with_the_same_user_email_stay_separate(rig):
    rig2conn = FakeConnector()
    conns = {BOT_KEY: rig.conn, "botkey-B": rig2conn}
    rig.registry = Registry(rig.backend, make_connector=lambda cfg: conns[
        BOT_KEY if cfg.app_id == APP else "botkey-B"])
    rig.backend.conversations[(BOT_KEY, "boss@acme.test")] = {"conversation_id": "a:A", "service_url": SVC}
    rig.backend.conversations[("botkey-B", "boss@acme.test")] = {"conversation_id": "a:B", "service_url": SVC}
    rig.backend.registered.add("botkey-B")
    rig.backend.members["botkey-B"] = {"boss@acme.test"}
    rig.backend.pending = [note(id=1), note(id=2, workspace="botkey-B")]
    assert poller(rig).deliver_notifications() == 2
    assert [c for _, c, _ in rig.conn.sent] == ["a:A"] and [c for _, c, _ in rig2conn.sent] == ["a:B"]


def test_unregistered_customer_notifications_are_not_acked_as_delivered(rig):
    rig.backend.pending = [note(workspace="botkey-gone")]
    assert poller(rig).deliver_notifications() == 0
    assert rig.backend.acks == [(1, "botkey-gone", False)]


# ---- secrets
def test_no_secrets_tokens_or_message_text_in_logs(rig, caplog):
    caplog.set_level(logging.DEBUG)
    rig.post(activity("my password is hunter2"))
    rig.post(activity(), tok=token(key=OTHER_PRIV))
    rig.conn.fail_send = True
    rig.post(activity(id="act-9"))
    for leak in ("hunter2", "secret-A", token()[:20], "Bearer"):
        assert leak not in caplog.text


def test_errors_never_leak_through_the_response(rig):
    rig.conn.fail_send = True
    rig.backend.down = False
    r = rig.post(activity())
    assert r.status_code == 200 and r.text in ("{}", "")          # handled; the channel is not retried forever


def test_health_endpoint_and_no_openapi_surface(rig):
    assert rig.client.get("/healthz").json() == {"ok": True}
    assert rig.client.get("/docs").status_code == 404 and rig.client.get("/openapi.json").status_code == 404
