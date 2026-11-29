import pytest

from it_slack_bot.backend import BackendUnavailable
from it_slack_bot.core import CANT_VERIFY, NOT_REGISTERED, TRY_LATER, Bot
from tests.fakes import FakeBackend, FakeGateway, gateways


@pytest.fixture()
def env():
    gw = FakeGateway({"U_EMP": "emp@x.com", "U_BOSS": "boss@x.com", "U_OTHER": "other@x.com"})
    be = FakeBackend()
    return Bot(be, gateways({"T_A": gw})), be, gw


# ---- employee -> ticket
def test_happy_path_waiting_approval(env):
    bot, be, gw = env
    reply = bot.handle_text("T_A", "U_EMP", "I forgot my password")
    assert "asked your manager" in reply
    assert be.tickets_created == [("T_A", "emp@x.com", "I forgot my password")]


def test_secrets_redacted_before_backend(env):
    bot, be, _ = env
    bot.handle_text("T_A", "U_EMP", "my password is hunter2 and token: abc123 xoxb-1234-secret")
    sent = be.tickets_created[0][2]
    assert "hunter2" not in sent and "abc123" not in sent and "xoxb-1234" not in sent


def test_unknown_user_gets_friendly_reply_and_no_ticket(env):
    bot, be, gw = env
    gw.users["U_NEW"] = "stranger@evil.com"
    assert bot.handle_text("T_A", "U_NEW", "password reset") == NOT_REGISTERED
    assert be.tickets_created == []


def test_identity_not_verifiable(env):
    bot, be, _ = env
    assert bot.handle_text("T_A", "U_GHOST", "help") == CANT_VERIFY  # no email on Slack profile
    assert be.tickets_created == []


def test_unregistered_workspace(env):
    bot, *_ = env
    assert bot.handle_text("T_NOPE", "U_EMP", "help") == NOT_REGISTERED


def test_backend_down(env):
    bot, be, _ = env
    be.down = True
    assert bot.handle_text("T_A", "U_EMP", "help") == TRY_LATER


def test_empty_text(env):
    bot, be, _ = env
    assert "Tell me" in bot.handle_text("T_A", "U_EMP", "   ")
    assert be.tickets_created == []


# ---- approver buttons
def test_approve_updates_message(env):
    bot, be, gw = env
    out = bot.handle_decision("T_A", "U_BOSS", 3, True, "D1", "111.1", "Emp wants a reset")
    assert out == "done"
    assert be.decisions == [("T_A", "boss@x.com", 3, True)]
    assert "Approved" in gw.updates[0][2] and "<@U_BOSS>" in gw.updates[0][2]
    assert all(b["type"] == "section" for b in gw.updates[0][3])  # buttons removed


def test_reject(env):
    bot, be, gw = env
    assert bot.handle_decision("T_A", "U_BOSS", 3, False, "D1", "1", "x") == "rejected"
    assert "Rejected" in gw.updates[0][2]


def test_wrong_user_click_is_denied_by_backend(env):
    bot, be, gw = env
    out = bot.handle_decision("T_A", "U_OTHER", 3, True, "D1", "1", "x")
    assert out == "forbidden"
    assert be.decisions[0][1] == "other@x.com"  # the clicker's identity, not the intended one
    assert gw.updates == [] and gw.ephemerals  # message untouched, clicker told no


def test_requester_cannot_self_approve(env):
    bot, _, gw = env
    assert bot.handle_decision("T_A", "U_EMP", 3, True, "D1", "1", "x") == "forbidden"
    assert gw.updates == []


@pytest.mark.parametrize("status,label", [("409", "already decided"), ("410", "expired")])
def test_stale_buttons(env, status, label):
    bot, be, gw = env
    be.decide_status = status
    assert bot.handle_decision("T_A", "U_BOSS", 3, True, "D1", "1", "x") == label
    assert label in gw.updates[0][2]


def test_decision_backend_down(env):
    bot, be, gw = env
    be.down = True
    assert bot.handle_decision("T_A", "U_BOSS", 3, True, "D1", "1", "x") == "unavailable"
    assert gw.updates == [] and gw.ephemerals


def test_decision_unverifiable_clicker(env):
    bot, be, gw = env
    assert bot.handle_decision("T_A", "U_GHOST", 3, True, "D1", "1", "x") == "unverified"
    assert be.decisions == []


# ---- notifications
def note(**kw):
    base = {"id": 1, "team_id": "T_A", "event": "approval_requested",
            "recipient_email": "boss@x.com", "ticket_id": 7, "action_id": 3,
            "requester_name": "Emp", "ticket_status": "waiting_approval", "ticket_text": "x"}
    return {**base, **kw}


def test_approval_request_delivered_with_buttons(env):
    bot, be, gw = env
    be.pending = [note()]
    assert bot.deliver_notifications() == 1
    channel, text, blocks = gw.posts[0]
    assert channel == "U_BOSS" and "Emp" in text
    assert {e["value"] for e in blocks[1]["elements"]} == {"3"}
    assert be.acks == [(1, "T_A", True)]


def test_status_updates_to_requester(env):
    bot, be, gw = env
    be.pending = [note(id=2, event="resolved", recipient_email="emp@x.com"),
                  note(id=3, event="escalated", recipient_email="emp@x.com")]
    assert bot.deliver_notifications() == 2
    assert "approved" in gw.posts[0][1] and "human" in gw.posts[1][1]
    assert all(p[0] == "U_EMP" and p[2] is None for p in gw.posts)


def test_slack_failure_is_not_acked_as_delivered(env):
    bot, be, gw = env
    gw.fail_post = True
    be.pending = [note()]
    assert bot.deliver_notifications() == 0
    assert be.acks == [(1, "T_A", False)]


def test_recipient_not_in_slack(env):
    bot, be, _ = env
    be.pending = [note(recipient_email="nobody@x.com")]
    assert bot.deliver_notifications() == 0 and be.acks == [(1, "T_A", False)]


def test_notification_for_unknown_workspace(env):
    bot, be, gw = env
    be.pending = [note(team_id="T_B")]
    assert bot.deliver_notifications() == 0
    assert gw.posts == [] and be.acks == [(1, "T_B", False)]


def test_workspace_mapping_isolation():
    gw_a = FakeGateway({"UA": "boss@x.com"})
    gw_b = FakeGateway({"UB": "boss@x.com"})  # same email, different company
    be = FakeBackend(registered=("T_A", "T_B"))
    bot = Bot(be, gateways({"T_A": gw_a, "T_B": gw_b}))
    be.pending = [note(id=1, team_id="T_A"), note(id=2, team_id="T_B")]
    bot.deliver_notifications()
    assert [p[0] for p in gw_a.posts] == ["UA"] and [p[0] for p in gw_b.posts] == ["UB"]


def test_poll_survives_backend_down(env):
    bot, be, _ = env
    be.down = True
    assert bot.deliver_notifications() == 0


def test_ack_failure_does_not_crash(env):
    bot, be, gw = env
    be.pending = [note()]

    def boom(*a):
        raise BackendUnavailable("x")
    be.ack = boom
    assert bot.deliver_notifications() == 0


# ---- rendering per action type (Phase 2)
@pytest.mark.parametrize("kind,expected", [
    ("add_to_group", "add *Emp* to the group *Finance*"),
    ("remove_from_group", "remove *Emp* from the group *Finance*"),
    ("disable_account", "DISABLE the account of *Emp*"),
    ("enable_account", "re-enable the account of *Emp*"),
    ("password_reset", "password reset"),
])
def test_approval_wording_per_action_type(env, kind, expected):
    bot, be, gw = env
    be.pending = [note(action_type=kind, target_name="Emp", group_name="Finance",
                       requester_name="Admin")]
    bot.deliver_notifications()
    text, blocks = gw.posts[0][1], gw.posts[0][2]
    assert expected in text
    assert {e["value"] for e in blocks[1]["elements"]} == {"3"}  # buttons always present


def test_old_notifications_without_action_type_still_render_as_reset(env):
    bot, be, gw = env
    be.pending = [note()]  # no action_type field
    bot.deliver_notifications()
    assert "password reset" in gw.posts[0][1]


@pytest.mark.parametrize("kind,expected", [
    ("add_to_group", "*Emp* was added".replace("*", "")),
    ("remove_from_group", "was removed from"),
    ("disable_account", "is disabled"),
    ("enable_account", "is enabled"),
])
def test_resolved_wording_per_action_type(env, kind, expected):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com", action_type=kind,
                       target_name="Emp", group_name="Finance")]
    bot.deliver_notifications()
    assert expected in gw.posts[0][1] and gw.posts[0][2] is None


def test_reset_resolved_shows_sspr_link_and_no_password(env):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com",
                       action_type="password_reset", detail="https://aka.ms/sspr")]
    bot.deliver_notifications()
    text = gw.posts[0][1]
    assert "<https://aka.ms/sspr|reset your password>" in text
    assert "No password is ever sent in chat" in text


@pytest.mark.parametrize("detail", [None, "", "javascript:alert(1)", "http://insecure.example"])
def test_reset_resolved_ignores_non_https_detail(env, detail):
    bot, be, gw = env
    be.pending = [note(event="resolved", recipient_email="emp@x.com",
                       action_type="password_reset", detail=detail)]
    bot.deliver_notifications()
    assert "<" not in gw.posts[0][1] and "self-service" in gw.posts[0][1]


def test_names_cannot_inject_slack_mentions_or_links(env):
    bot, be, gw = env
    be.pending = [note(action_type="add_to_group", target_name="<!channel> Emp",
                       group_name="<https://evil.example|click>", requester_name="A&B")]
    bot.deliver_notifications()
    text = gw.posts[0][1]
    assert "<!channel>" not in text and "<https://evil" not in text
    assert "&lt;!channel&gt;" in text and "A&amp;B" in text


def test_manually_resolved_ticket_notification(env):
    bot, be, gw = env
    be.pending = [note(id=9, event="ticket_resolved", recipient_email="emp@x.com",
                       action_id=None, ticket_id=12)]
    assert bot.deliver_notifications() == 1
    channel, text, blocks = gw.posts[0]
    assert channel == "U_EMP" and "Ticket #12 has been resolved by the IT team" in text
    assert blocks is None and "human" not in text and "password" not in text


def test_unknown_future_events_do_not_claim_a_resolution(env):
    bot, be, gw = env
    be.pending = [note(id=10, event="something_new", recipient_email="emp@x.com", action_id=None)]
    bot.deliver_notifications()
    assert "resolved" not in gw.posts[0][1]
