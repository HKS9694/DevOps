import logging

import pytest

from it_bot_core.bot import CANT_VERIFY, EMPTY_TEXT, NOT_REGISTERED, TRY_LATER, Bot
from it_bot_core.errors import BackendUnavailable
from it_bot_core.message import B, L, MessageRef, T
from it_bot_core.testing import FakeBackend, FakeGateway, gateways

REF = MessageRef("D1", "111.1")


@pytest.fixture()
def env():
    gw = FakeGateway({"U_EMP": "emp@x.com", "U_BOSS": "boss@x.com", "U_OTHER": "other@x.com"})
    be = FakeBackend()
    return Bot(be, gateways({"W_A": gw})), be, gw


# ---- employee -> ticket
def test_happy_path_waiting_approval(env):
    bot, be, _ = env
    reply = bot.handle_text("W_A", "U_EMP", "I forgot my password")
    assert "asked your manager" in reply
    assert be.tickets_created == [("W_A", "emp@x.com", "I forgot my password")]


def test_secrets_redacted_before_backend(env):
    bot, be, _ = env
    bot.handle_text("W_A", "U_EMP", "my password is hunter2 and token: abc123 xoxb-1234-secret")
    sent = be.tickets_created[0][2]
    assert "hunter2" not in sent and "abc123" not in sent and "xoxb-1234" not in sent


def test_unknown_user_gets_friendly_reply_and_no_ticket(env):
    bot, be, gw = env
    gw.users["U_NEW"] = "stranger@evil.com"
    assert bot.handle_text("W_A", "U_NEW", "password reset") == NOT_REGISTERED
    assert be.tickets_created == []


def test_identity_not_verifiable(env):
    bot, be, _ = env
    assert bot.handle_text("W_A", "U_GHOST", "help") == CANT_VERIFY
    assert be.tickets_created == []


def test_unregistered_workspace(env):
    bot, *_ = env
    assert bot.handle_text("W_NOPE", "U_EMP", "help") == NOT_REGISTERED


def test_backend_down(env):
    bot, be, _ = env
    be.down = True
    assert bot.handle_text("W_A", "U_EMP", "help") == TRY_LATER


def test_empty_text(env):
    bot, be, _ = env
    assert bot.handle_text("W_A", "U_EMP", "   ") == EMPTY_TEXT
    assert be.tickets_created == []


# ---- approver buttons
def test_approve_updates_message(env):
    bot, be, gw = env
    assert bot.handle_decision("W_A", "U_BOSS", 3, True, REF) == "done"
    assert be.decisions == [("W_A", "boss@x.com", 3, True)]
    ref, message = gw.updates[0]
    assert ref == REF and message.plain() == "Approved by you."
    assert message.approve_action_id is None                       # the buttons are gone


def test_reject(env):
    bot, _, gw = env
    assert bot.handle_decision("W_A", "U_BOSS", 3, False, REF) == "rejected"
    assert gw.updates[0][1].plain() == "Rejected by you."


def test_wrong_user_click_is_denied_by_backend(env):
    bot, be, gw = env
    assert bot.handle_decision("W_A", "U_OTHER", 3, True, REF) == "forbidden"
    assert be.decisions[0][1] == "other@x.com"          # the clicker's identity, not the intended one
    assert gw.updates == [] and gw.ephemerals           # message untouched, clicker told no


def test_requester_cannot_self_approve(env):
    bot, _, gw = env
    assert bot.handle_decision("W_A", "U_EMP", 3, True, REF) == "forbidden"
    assert gw.updates == []


@pytest.mark.parametrize("status,label", [("409", "already decided"), ("410", "expired")])
def test_stale_buttons(env, status, label):
    bot, be, gw = env
    be.decide_status = status
    assert bot.handle_decision("W_A", "U_BOSS", 3, True, REF) == label
    assert label in gw.updates[0][1].plain()


def test_decision_backend_down(env):
    bot, be, gw = env
    be.down = True
    assert bot.handle_decision("W_A", "U_BOSS", 3, True, REF) == "unavailable"
    assert gw.updates == [] and gw.ephemerals


def test_decision_unverifiable_clicker(env):
    bot, be, gw = env
    assert bot.handle_decision("W_A", "U_GHOST", 3, True, REF) == "unverified"
    assert be.decisions == []


# ---- notifications
def note(**kw):
    base = {"id": 1, "workspace": "W_A", "event": "approval_requested",
            "recipient_email": "boss@x.com", "ticket_id": 7, "action_id": 3,
            "requester_name": "Emp", "ticket_status": "waiting_approval", "ticket_text": "x"}
    return {**base, **kw}


def test_approval_request_delivered_with_buttons(env):
    bot, be, gw = env
    be.pending = [note()]
    assert bot.deliver_notifications() == 1
    target, message = gw.sent[0]
    assert target == "U_BOSS" and "Emp" in message.plain()
    assert message.approve_action_id == 3                         # buttons carry only the id
    assert be.acks == [(1, "W_A", True)]


def test_status_updates_to_requester(env):
    bot, be, gw = env
    be.pending = [note(id=2, event="resolved", recipient_email="emp@x.com"),
                  note(id=3, event="escalated", recipient_email="emp@x.com")]
    assert bot.deliver_notifications() == 2
    assert "approved" in gw.sent[0][1].plain() and "human" in gw.sent[1][1].plain()
    assert all(t == "U_EMP" and m.approve_action_id is None for t, m in gw.sent)


def test_chat_failure_is_not_acked_as_delivered(env):
    bot, be, gw = env
    gw.fail_send = True
    be.pending = [note()]
    assert bot.deliver_notifications() == 0
    assert be.acks == [(1, "W_A", False)]


def test_recipient_not_reachable(env):
    bot, be, _ = env
    be.pending = [note(recipient_email="nobody@x.com")]
    assert bot.deliver_notifications() == 0 and be.acks == [(1, "W_A", False)]


def test_notification_for_unknown_workspace(env):
    bot, be, gw = env
    be.pending = [note(workspace="W_B")]
    assert bot.deliver_notifications() == 0
    assert gw.sent == [] and be.acks == [(1, "W_B", False)]


def test_workspace_mapping_isolation():
    gw_a, gw_b = FakeGateway({"UA": "boss@x.com"}), FakeGateway({"UB": "boss@x.com"})
    be = FakeBackend(registered=("W_A", "W_B"))
    bot = Bot(be, gateways({"W_A": gw_a, "W_B": gw_b}))
    be.pending = [note(id=1, workspace="W_A"), note(id=2, workspace="W_B")]
    bot.deliver_notifications()
    assert [t for t, _ in gw_a.sent] == ["UA"] and [t for t, _ in gw_b.sent] == ["UB"]


def test_poll_survives_backend_down(env):
    bot, be, _ = env
    be.down = True
    assert bot.deliver_notifications() == 0


def test_ack_failure_does_not_crash(env):
    bot, be, _ = env
    be.pending = [note()]

    def boom(*a):
        raise BackendUnavailable("x")
    be.ack = boom
    assert bot.deliver_notifications() == 0


# ---- wording per action type (plain text; platforms add their own markup)
@pytest.mark.parametrize("kind,expected", [
    ("add_to_group", "asks to add Emp to the group Finance"),
    ("remove_from_group", "asks to remove Emp from the group Finance"),
    ("disable_account", "asks to DISABLE the account of Emp"),
    ("enable_account", "asks to re-enable the account of Emp"),
    ("password_reset", "password reset"),
])
def test_approval_wording_per_action_type(env, kind, expected):
    bot, be, gw = env
    be.pending = [note(action_type=kind, target_name="Emp", group_name="Finance",
                       requester_name="Admin")]
    bot.deliver_notifications()
    assert expected in gw.sent[0][1].plain() and gw.sent[0][1].approve_action_id == 3


def test_old_notifications_without_action_type_render_as_reset(env):
    bot, be, gw = env
    be.pending = [note()]
    bot.deliver_notifications()
    assert "password reset" in gw.sent[0][1].plain()


@pytest.mark.parametrize("kind,expected", [
    ("add_to_group", "Emp was added to Finance"),
    ("remove_from_group", "Emp was removed from Finance"),
    ("disable_account", "account of Emp is disabled"),
    ("enable_account", "account of Emp is enabled"),
])
def test_resolved_wording_per_action_type(env, kind, expected):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type=kind,
                       target_name="Emp", group_name="Finance")]
    bot.deliver_notifications()
    assert expected in gw.sent[0][1].plain() and gw.sent[0][1].approve_action_id is None


def test_reset_resolved_carries_a_link_part_and_no_password(env):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type="password_reset",
                       detail="https://aka.ms/sspr")]
    bot.deliver_notifications()
    message = gw.sent[0][1]
    assert L("reset your password", "https://aka.ms/sspr") in message.parts
    assert "No password is ever sent in chat" in message.plain()


@pytest.mark.parametrize("detail", [None, "", "javascript:alert(1)", "http://insecure.example"])
def test_reset_resolved_ignores_non_https_detail(env, detail):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type="password_reset",
                       detail=detail)]
    bot.deliver_notifications()
    message = gw.sent[0][1]
    assert not [p for p in message.parts if isinstance(p, L)] and "self-service" in message.plain()


def test_user_supplied_names_only_ever_appear_in_text_or_bold_parts(env):
    """Adapters escape T/B parts in their own dialect; core never writes markup itself."""
    bot, be, gw = env
    hostile = "<!channel> [x](http://evil.example) *b* & <@U1>"
    be.pending = [note(action_type="add_to_group", target_name=hostile, group_name=hostile,
                       requester_name=hostile)]
    bot.deliver_notifications()
    message = gw.sent[0][1]
    assert all(isinstance(p, (T, B)) for p in message.parts)
    assert hostile in message.plain()                    # unchanged: escaping is the adapter's job


def test_manually_resolved_ticket_notification(env):
    bot, be, gw = env
    be.pending = [note(id=9, event="ticket_resolved", recipient_email="emp@x.com", action_id=None,
                       ticket_id=12)]
    assert bot.deliver_notifications() == 1
    target, message = gw.sent[0]
    assert target == "U_EMP" and "Ticket #12 has been resolved by the IT team" in message.plain()
    assert "human" not in message.plain() and "password" not in message.plain()


def test_unknown_future_events_do_not_claim_a_resolution(env):
    bot, be, gw = env
    be.pending = [note(id=10, event="something_new", recipient_email="emp@x.com", action_id=None)]
    bot.deliver_notifications()
    assert "resolved" not in gw.sent[0][1].plain()


# ---- secrets
def test_nothing_secret_logged(caplog):
    caplog.set_level(logging.DEBUG)
    gw = FakeGateway({"U": "emp@x.com"}, fail_send=True)
    be = FakeBackend()
    bot = Bot(be, gateways({"W_A": gw}))
    bot.handle_text("W_A", "U", "my password is hunter2")
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_id=None)]
    bot.deliver_notifications()
    assert "hunter2" not in caplog.text


def test_assert_implements_catches_drift():
    from it_bot_core.gateway import ChatGateway
    from it_bot_core.testing import FakeGateway, assert_implements

    assert_implements(ChatGateway, FakeGateway)

    class Drifted:
        def user_email(self, user_id): ...
        def user_ref_by_email(self, email): ...
        def send(self, message, target): ...        # arguments swapped
        def ephemeral(self, channel, user_id, text): ...
        def update(self, ref, message): ...
    with pytest.raises(AssertionError):
        assert_implements(ChatGateway, Drifted)

    class Missing:
        def user_email(self, user_id): ...
    with pytest.raises(AssertionError):
        assert_implements(ChatGateway, Missing)


def test_leak_alert_approval_names_the_target_and_the_signout(env):
    bot, be, gw = env
    be.pending = [note(reason="leak_alert", target_name="Jane", revoke_sessions=True)]
    bot.deliver_notifications()
    m = gw.sent[0][1]
    assert "leaked-password alert" in m.plain() and "Jane" in m.plain()
    assert "signed out of all sessions" in m.plain() and m.approve_action_id == 3
    be.pending, gw.sent = [note(id=2, reason="leak_alert", target_name="Jane")], []
    bot.deliver_notifications()
    assert "signed out" not in gw.sent[0][1].plain()


def test_exposure_notifications_are_plain_text_and_carry_no_buttons(env):
    bot, be, gw = env
    be.pending = [note(id=5, event="exposure_alert", detail="*bold* jane@x.com: 1 breach(es), worst severity high."),
                  note(id=6, event="exposure_alert_user", detail="Passwords were exposed in 1 breach.")]
    assert bot.deliver_notifications() == 2
    for _, m in gw.sent:
        assert m.approve_action_id is None
    assert "worst severity high" in gw.sent[0][1].plain() and "Advisory" in gw.sent[0][1].plain()
    assert "never requested" not in gw.sent[1][1].plain() and "change that password" in gw.sent[1][1].plain()


def test_watchdog_alert_is_plain_text_without_buttons(env):
    bot, be, gw = env
    be.pending = [note(id=9, event="watchdog_alert", detail="2 new high-severity AWS issue(s): *Remote login* open")]
    assert bot.deliver_notifications() == 1
    m = gw.sent[0][1]
    assert m.approve_action_id is None and "Cloud Watchdog" in m.plain() and "Nothing was changed automatically" in m.plain()
    assert "2 new high-severity" in m.plain()


def test_bot_decrypts_with_any_key_in_a_rotation_list(monkeypatch):
    from cryptography.fernet import Fernet

    from it_bot_core import crypto
    old, new = Fernet.generate_key(), Fernet.generate_key()
    token = Fernet(old).encrypt(b"xoxb-token").decode()
    monkeypatch.setenv("ENCRYPTION_KEY", f"{new.decode()},{old.decode()}")
    assert crypto.decrypt(token) == "xoxb-token"
    monkeypatch.setenv("ENCRYPTION_KEY", new.decode())
    import pytest
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(token)


def test_security_alert_is_plain_text_without_buttons(env):
    bot, be, gw = env
    be.pending = [note(id=11, event="security_alert", detail="1 new high-severity finding(s): *Shadow* AI paste")]
    assert bot.deliver_notifications() == 1
    m = gw.sent[0][1]
    assert m.approve_action_id is None and "Security alert" in m.plain() and "Advisory only" in m.plain()


def test_disable_key_wording_and_reminder(env):
    bot, be, gw = env
    be.pending = [note(action_type="disable_key", target_name="Priya", requester_name="Admin", key_label="AKIA...K9LM", key_name="backup-svc")]
    bot.deliver_notifications()
    text = gw.sent[0][1].plain()
    assert "DISABLE the key AKIA...K9LM" in text and "Priya" in text and gw.sent[0][1].approve_action_id == 3
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type="disable_key", detail="In the AWS console open IAM.")]
    bot.deliver_notifications()
    assert "approved" in gw.sent[1][1].plain() and "AWS console" in gw.sent[1][1].plain() and "password" not in gw.sent[1][1].plain()
    be.pending = [note(event="key_reminder", recipient_email="emp@x.com", detail="Reminder: the key AKIA...K9LM is due for rotation.")]
    bot.deliver_notifications()
    assert "due for rotation" in gw.sent[2][1].plain() and gw.sent[2][1].approve_action_id is None


def test_restore_test_wording(env):
    bot, be, gw = env
    be.pending = [note(action_type="restore_test", requester_name="Admin", resource_name="orders-db")]
    bot.deliver_notifications()
    text = gw.sent[0][1].plain()
    assert "TEST RESTORE of orders-db" in text and "sandbox" in text and "production account is not touched" in text and gw.sent[0][1].approve_action_id == 3
    be.pending = [note(event="restore_result", recipient_email="emp@x.com", action_type="restore_test", detail="Test restore of orders-db worked.")]
    bot.deliver_notifications()
    assert "worked" in gw.sent[1][1].plain() and gw.sent[1][1].approve_action_id is None


def test_agent_action_wording(env):
    bot, be, gw = env
    be.pending = [note(action_type="agent_action", agent_name="Helpdesk assistant", tool="send_bulk_email", risk="high", summary="newsletter to all staff")]
    bot.deliver_notifications()
    text = gw.sent[0][1].plain()
    assert "AI agent Helpdesk assistant" in text and "send_bulk_email" in text and "high risk" in text and "one action once" in text and gw.sent[0][1].approve_action_id == 3
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type="agent_action", detail="Approved.")]
    bot.deliver_notifications()
    assert "agent action was approved" in gw.sent[1][1].plain()
