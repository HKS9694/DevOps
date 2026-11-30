"""Slack-specific: how neutral messages become Block Kit, escaping, and the Web API wrapper."""
import pytest
from it_bot_core.errors import GatewayError
from it_bot_core.message import B, L, Message, MessageRef, T, msg

from it_slack_bot.gateway import APPROVE_ID, REJECT_ID, WebClientGateway, blocks_for, render


def test_bold_text_and_links_render_as_mrkdwn():
    m = msg("Ticket #1: ", B("done"), " see ", L("the page", "https://aka.ms/sspr"))
    assert render(m) == "Ticket #1: *done* see <https://aka.ms/sspr|the page>"


@pytest.mark.parametrize("url", ["http://insecure.example", "javascript:alert(1)", ""])
def test_only_https_links_are_links(url):
    assert render(Message((L("click", url),))) == "click"


def test_names_cannot_inject_mentions_links_or_markup():
    hostile = "<!channel> <https://evil.example|click> A&B"
    out = render(msg(B(hostile), " and ", T(hostile)))
    assert "<!channel>" not in out and "<https://evil" not in out
    assert out.count("&lt;!channel&gt;") == 2 and out.count("A&amp;B") == 2


def test_link_label_and_url_are_escaped_too():
    out = render(Message((L("a<b>", "https://x.example/p?q=1&r=<2>|evil"),)))
    assert "<b>" not in out and "|evil" not in out and "&lt;2&gt;" in out


def test_approval_blocks_carry_only_the_action_id():
    blocks = blocks_for("text", 42)
    buttons = blocks[1]["elements"]
    assert [b["action_id"] for b in buttons] == [APPROVE_ID, REJECT_ID]
    assert {b["value"] for b in buttons} == {"42"} and blocks_for("text", None) is None


class FakeWeb:
    def __init__(self):
        self.calls = []
        self.user = {"profile": {"email": "emp@x.com"}}

    def __getattr__(self, name):
        def call(**kw):
            self.calls.append((name, kw))
            if name == "users_info":
                return {"user": self.user}
            if name == "users_lookupByEmail":
                return {"user": {"id": "U9"}}
            return {"ok": True}
        return call


@pytest.fixture()
def gw():
    g = WebClientGateway("xoxb-secret-token")
    g._c = FakeWeb()
    return g


def test_send_posts_text_and_buttons(gw):
    gw.send("U1", msg(B("Emma"), " asks", approve=7))
    name, kw = gw._c.calls[0]
    assert name == "chat_postMessage" and kw["channel"] == "U1" and kw["text"] == "*Emma* asks"
    assert kw["blocks"][1]["elements"][0]["value"] == "7"


def test_send_without_approval_has_no_blocks(gw):
    gw.send("U1", msg("hi"))
    assert gw._c.calls[0][1]["blocks"] is None


def test_update_keeps_the_request_and_removes_the_buttons(gw):
    gw.update(MessageRef("D1", "1.1", "*Emma* asks"), Message((B("Approved"), T(" by you."))))
    name, kw = gw._c.calls[0]
    assert name == "chat_update" and kw["ts"] == "1.1"
    assert kw["text"] == "*Emma* asks\n*Approved* by you."
    assert all(b["type"] == "section" for b in kw["blocks"])


def test_ephemeral_is_escaped(gw):
    gw.ephemeral("D1", "U1", "a <b> & c")
    assert gw._c.calls[0][1]["text"] == "a &lt;b&gt; &amp; c"


def test_email_lookup_ignores_bots_and_deleted_users(gw):
    assert gw.user_email("U1") == "emp@x.com"
    gw._c.user = {"is_bot": True, "profile": {"email": "bot@x.com"}}
    assert gw.user_email("U1") is None
    gw._c.user = {"deleted": True, "profile": {"email": "gone@x.com"}}
    assert gw.user_email("U1") is None


def test_api_errors_become_gateway_errors_without_leaking_the_token():
    from slack_sdk.errors import SlackApiError
    g = WebClientGateway("xoxb-secret-token")

    class Boom:
        def users_info(self, **kw):
            raise SlackApiError("detail xoxb-secret-token", {"error": "ratelimited"})

        def users_lookupByEmail(self, **kw):
            raise SlackApiError("x", {"error": "users_not_found"})

        def chat_postMessage(self, **kw):
            raise RuntimeError("network down xoxb-secret-token")
    g._c = Boom()
    with pytest.raises(GatewayError) as e:
        g.user_email("U1")
    assert str(e.value) == "ratelimited"
    assert g.user_ref_by_email("x@y.z") is None            # not found is not an error
    with pytest.raises(GatewayError) as e:
        g.send("U1", msg("x"))
    assert "xoxb" not in str(e.value) and e.value.__cause__ is None


def test_slack_adapters_satisfy_the_shared_interfaces():
    from it_bot_core.backend import Backend
    from it_bot_core.gateway import ChatGateway
    from it_bot_core.testing import assert_implements

    from it_slack_bot.backend import SlackBackend
    assert_implements(ChatGateway, WebClientGateway)
    assert_implements(Backend, SlackBackend)
