import json

import pytest
from it_bot_core.message import B, L, Message, T, msg

from it_teams_bot.cards import card_activity, md_escape, message_activity, render, strip_mentions


def body(activity):
    return activity["attachments"][0]["content"]


def test_activity_is_a_valid_adaptive_card_message():
    a = message_activity(msg(B("Emma"), " asks", approve=7))
    assert a["type"] == "message" and a["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = body(a)
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4" and "$schema" in card
    assert card["body"] == [{"type": "TextBlock", "text": "**Emma** asks", "wrap": True}]
    json.dumps(a)                                                   # serialisable
    assert a["summary"] == "Emma asks"


def test_approval_buttons_carry_only_the_action_id_the_decision_and_display_context():
    card = body(message_activity(msg("Emma asks for a reset", approve=7)))
    approve, reject = card["actions"]
    assert (approve["type"], approve["title"], approve["style"]) == ("Action.Submit", "Approve", "positive")
    assert (reject["title"], reject["style"]) == ("Reject", "destructive")
    for action, decision in ((approve, "approve"), (reject, "reject")):
        assert set(action["data"]) == {"it", "action_id", "decision", "ctx"}
        assert (action["data"]["it"], action["data"]["action_id"], action["data"]["decision"]) == ("decision", 7, decision)


def test_no_buttons_without_an_approval():
    assert "actions" not in body(message_activity(msg("hello")))


def test_context_and_summary_are_length_capped():
    long = "x" * 1000
    a = card_activity("t", long, 3, long)
    assert len(a["summary"]) <= 150 and len(body(a)["actions"][0]["data"]["ctx"]) <= 200


@pytest.mark.parametrize("raw,expected", [
    ("a*b_c", r"a\*b\_c"), ("[x](http://evil.example)", r"\[x\](http://evil.example)"),
    ("`code`", r"\`code\`"), ("<!channel> <at>x</at>", r"\<!channel\> \<at\>x\</at\>"),
    ("line1\nline2\r\n  line3", "line1 line2 line3"), ("plain text, (ok) #7 - fine.", "plain text, (ok) #7 - fine."),
])
def test_markdown_escaping(raw, expected):
    assert md_escape(raw) == expected


def test_hostile_names_cannot_create_links_emphasis_or_markup():
    hostile = "[click](https://evil.example) **bold** <b>x</b> `c`"
    out = render(msg(B(hostile), " and ", T(hostile)))
    assert "[click](" not in out.replace(r"\[click\](", "")      # every "[" is escaped
    assert "**bold**" not in out.replace(r"\*\*bold\*\*", "") and "<b>" not in out.replace(r"\<b\>", "")


@pytest.mark.parametrize("text,expected", [
    ("1. Boss", r"1\. Boss"), ("12) x", r"12\) x"), ("- x", r"\- x"), ("+ x", r"\+ x"),
    ("# h", r"\# h"), ("### h", r"\### h"), ("#hashtag", "#hashtag"), ("-5 degrees", "-5 degrees"),
    ("2024 plan", "2024 plan"), ("Ticket #7", "Ticket #7"),
])
def test_a_message_cannot_become_a_heading_or_list_by_how_it_starts(text, expected):
    assert render(msg(text)) == expected


def test_only_clean_https_links_are_links():
    assert render(msg(L("reset", "https://aka.ms/sspr"))) == "[reset](https://aka.ms/sspr)"
    for url in ("http://x.example", "javascript:alert(1)", "", "https://x.example/a b",
                "https://x.example/)evil(", "https://x.example/<b>"):
        assert render(Message((L("label", url),))) == "label"


def test_inbound_mentions_are_stripped():
    assert strip_mentions("<at>EsyIT Manage</at> I can't print") == "I can't print"
    assert strip_mentions("hello <AT>x</AT>\n world") == "hello world"
