import pytest
from it_bot_core.errors import BackendUnavailable, GatewayError
from it_bot_core.message import B, MessageRef, msg

from it_teams_bot.cards import render
from it_teams_bot.gateway import TeamsGateway
from tests.fakes import CONV, SVC, FakeBackend, FakeConnector


def make(members=None, **kw):
    conn, be = FakeConnector(members), FakeBackend()
    return TeamsGateway(conn, be, "botkey-A", service_url=SVC, conversation_id=CONV, **kw), conn, be


def test_email_comes_from_the_roster_and_is_cached():
    gw, conn, _ = make()
    assert gw.user_email("29:emma") == "emma@acme.test"
    assert gw.user_email("29:emma") == "emma@acme.test"
    assert len(conn.member_calls) == 1


def test_upn_is_used_when_there_is_no_email_and_case_is_normalised():
    gw, _, _ = make({"29:x": {"userPrincipalName": "Emma@Acme.TEST"}})
    assert gw.user_email("29:x") == "emma@acme.test"


@pytest.mark.parametrize("member", [{}, {"email": ""}, {"email": "not an email"},
                                    {"email": "a@b.c' or 1=1 --"}, {"email": "x/y@z.com"}])
def test_unusable_emails_are_treated_as_unverifiable(member):
    gw, _, _ = make({"29:x": member})
    assert gw.user_email("29:x") is None


def test_roster_failure_is_a_gateway_error_without_context_it_cannot_look_anything_up():
    gw, _, _ = make({})
    with pytest.raises(GatewayError):
        gw.user_email("29:unknown")
    bare = TeamsGateway(FakeConnector(), FakeBackend(), "botkey-A")
    with pytest.raises(GatewayError):
        bare.user_email("29:emma")


def test_send_posts_a_card_to_the_conversation():
    gw, conn, _ = make()
    gw.send(CONV, msg(B("Emma"), " asks", approve=3))
    svc, conv, activity = conn.sent[0]
    assert (svc, conv) == (SVC, CONV) and activity["attachments"][0]["content"]["actions"]


def test_cannot_send_to_a_conversation_it_knows_no_service_url_for():
    gw, conn, _ = make()
    with pytest.raises(GatewayError) as e:
        gw.send("a:somewhere-else", msg("x"))
    assert str(e.value) == "unknown_conversation" and conn.sent == []


def test_proactive_target_comes_from_the_stored_conversation():
    conn, be = FakeConnector(), FakeBackend()
    be.conversations[("botkey-A", "boss@acme.test")] = {"conversation_id": "a:BOSS",
                                                        "service_url": "https://smba.trafficmanager.net/amer"}
    gw = TeamsGateway(conn, be, "botkey-A")
    target = gw.user_ref_by_email("boss@acme.test")
    assert target == "a:BOSS"
    gw.send(target, msg("hi"))
    assert conn.sent[0][:2] == ("https://smba.trafficmanager.net/amer", "a:BOSS")
    assert gw.user_ref_by_email("nobody@acme.test") is None          # never messaged the bot


def test_backend_outage_during_lookup_is_a_gateway_error():
    gw, _, be = make()
    be.get_conversation = lambda *a: (_ for _ in ()).throw(BackendUnavailable("down"))
    with pytest.raises(GatewayError):
        gw.user_ref_by_email("boss@acme.test")


def test_update_replaces_the_card_keeping_the_escaped_context_and_dropping_the_buttons():
    gw, conn, _ = make()
    gw.update(MessageRef(CONV, "act-9", "Emma asks for a reset"), msg(B("Approved"), " by you."))
    svc, conv, aid, activity = conn.updated[0]
    card = activity["attachments"][0]["content"]
    assert (svc, conv, aid) == (SVC, CONV, "act-9") and "actions" not in card
    assert card["body"][0]["text"] == "Emma asks for a reset\n\n**Approved** by you."
    assert render(msg("x")) == "x"


def test_ephemeral_is_a_plain_note_in_the_same_chat():
    gw, conn, _ = make()
    gw.ephemeral(CONV, "29:emma", "You're not allowed to decide this request.")
    assert "not allowed" in conn.texts()[0]


def test_connector_failures_become_gateway_errors_with_a_short_reason():
    gw, conn, _ = make()
    conn.fail_send = True
    with pytest.raises(GatewayError) as e:
        gw.send(CONV, msg("x"))
    assert str(e.value) == "http_500"


def test_teams_adapters_satisfy_the_shared_interfaces():
    from it_bot_core.backend import Backend
    from it_bot_core.gateway import ChatGateway
    from it_bot_core.testing import assert_implements

    from it_teams_bot.backend import TeamsBackend
    assert_implements(ChatGateway, TeamsGateway)
    assert_implements(Backend, TeamsBackend)
