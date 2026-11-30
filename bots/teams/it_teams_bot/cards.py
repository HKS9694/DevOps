"""Neutral messages -> Teams: Markdown text inside Adaptive Cards (v1.4).

Every message is sent as one Adaptive Card so formatting is handled in one place. User-supplied
text (names, group names) is Markdown-escaped; only https links are links; approval buttons
(Action.Submit) carry just an action id, the decision and a short display-only context line.
"""
import re

from it_bot_core.message import B, L, Message

CARD = "application/vnd.microsoft.card.adaptive"
SCHEMA = "http://adaptivecards.io/schemas/adaptive-card.json"
# Only what changes meaning in Teams' Markdown subset: emphasis, code, links, HTML/autolinks.
# (Parentheses are harmless once "[" and "]" are escaped, so ordinary text stays readable.)
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>])")
_BLOCK_START = re.compile(r"^(?:(#)(?=#{0,5}\s)|([-+])(?=\s)|(\d+)([.)])(?=\s))")
_MENTION = re.compile(r"<at>.*?</at>", re.I | re.S)
_WS = re.compile(r"\s+")


def md_escape(text: str) -> str:
    """Escapes Markdown (and angle brackets) so text shows literally; newlines become spaces."""
    return _MD_SPECIAL.sub(r"\\\1", _WS.sub(" ", str(text)))


def _no_block_start(text: str) -> str:
    """A message must not turn into a heading or list because of how a name happens to start."""
    m = _BLOCK_START.match(text)
    if not m:
        return text
    if m.group(3):                       # "1. x": escape the delimiter, not the digit
        return f"{m.group(3)}\\{m.group(4)}" + text[m.end():]
    return "\\" + text


def strip_mentions(text: str) -> str:
    """Removes `<at>Bot</at>` mention markup from an inbound message."""
    return _WS.sub(" ", _MENTION.sub("", text)).strip()


def render(message: Message) -> str:
    out = []
    for p in message.parts:
        if isinstance(p, B):
            out.append(f"**{md_escape(p.s)}**")
        elif isinstance(p, L):
            safe = p.url.startswith("https://") and not re.search(r"[\s()<>\\]", p.url)
            out.append(f"[{md_escape(p.label)}]({p.url})" if safe else md_escape(p.label))
        else:
            out.append(md_escape(p.s))
    return _no_block_start("".join(out))


def card_activity(markdown: str, summary: str, approve_action_id: int | None = None,
                  context: str = "") -> dict:
    card: dict = {
        "type": "AdaptiveCard", "$schema": SCHEMA, "version": "1.4",
        "body": [{"type": "TextBlock", "text": markdown, "wrap": True}],
    }
    if approve_action_id is not None:
        base = {"it": "decision", "action_id": approve_action_id, "ctx": context[:200]}
        card["actions"] = [
            {"type": "Action.Submit", "title": "Approve", "style": "positive",
             "data": {**base, "decision": "approve"}},
            {"type": "Action.Submit", "title": "Reject", "style": "destructive",
             "data": {**base, "decision": "reject"}},
        ]
    return {"type": "message", "summary": summary[:150],
            "attachments": [{"contentType": CARD, "content": card}]}


def message_activity(message: Message) -> dict:
    return card_activity(render(message), message.plain(), message.approve_action_id,
                         message.plain())
