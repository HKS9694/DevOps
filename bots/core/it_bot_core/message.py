"""A tiny platform-neutral message model.

Core code never writes Slack or Teams markup. It builds a Message from plain text, bold text and
links; each platform adapter renders (and escapes) it in its own dialect. User-supplied values
(names, group names) only ever go into text/bold parts, so each adapter escapes them once.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class T:
    s: str


@dataclass(frozen=True)
class B:
    s: str


@dataclass(frozen=True)
class L:
    label: str
    url: str  # https only; adapters drop anything else to plain text


Part = T | B | L


@dataclass(frozen=True)
class Message:
    parts: tuple[Part, ...]
    approve_action_id: int | None = None   # show Approve / Reject buttons carrying only this id

    def plain(self) -> str:
        return "".join(p.label if isinstance(p, L) else p.s for p in self.parts)


def msg(*parts: "str | Part", approve: int | None = None) -> Message:
    return Message(tuple(T(p) if isinstance(p, str) else p for p in parts), approve)


@dataclass(frozen=True)
class MessageRef:
    """Points at a message we sent, so it can be updated. `original` is the platform-rendered body
    (opaque to core); adapters use it to keep context when they replace the buttons."""
    channel: str
    id: str
    original: str = ""
