"""The rules that turn key metadata into plain-language flags. Pure functions: no database, no network."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

DEFAULT_UNUSED_DAYS = 90
DEFAULT_ROTATE_DAYS = 90
LIMITS = (7, 730)          # allowed range for both thresholds, in days
FLAGS = ("unused", "old", "overprivileged", "no_owner")


@dataclass(frozen=True)
class Flag:
    code: str
    severity: str
    title: str
    why: str
    fix: str


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _days(since: datetime | None, now: datetime) -> int | None:
    since = _aware(since)
    return None if since is None else max(0, (now - since).days)


def evaluate(*, label: str, name: str, kind: str, status: str, created: datetime | None, last_used: datetime | None,
             privilege: str, privilege_detail: str, has_owner: bool, unused_days: int, rotate_days: int, now: datetime) -> list[Flag]:
    """Disabled or vanished keys raise nothing: they are not a way in."""
    if status not in ("active", "disable_approved"):
        return []
    what = f"{label}" + (f" ({name})" if name else "")
    out: list[Flag] = []
    admin = privilege == "admin"
    # a key that was never used counts from the day it was created
    # only access keys report when they were last used; for app credentials and OAuth apps "unknown" must not look like "unused"
    idle = _days(last_used or created, now) if kind == "access_key" else None
    if idle is not None and idle >= unused_days:
        out.append(Flag("unused", "critical" if admin else "high", f"Key not used for {idle} days: {what}",
                        "A credential nobody uses is still a way in. If it leaks, nobody will notice it being misused.",
                        "Confirm nobody needs it, then disable it. Disabling can be undone; deleting cannot."))
    age = _days(created, now)
    if age is not None and age >= rotate_days and kind != "oauth_app":
        out.append(Flag("old", "medium", f"Key older than {rotate_days} days ({age} days): {what}",
                        "Long-lived keys have more time to leak and rarely get rotated.",
                        "Create a new key, switch the service that uses it, then disable the old one."))
    if privilege in ("admin", "broad"):
        out.append(Flag("overprivileged", "high", f"Too much access: {what}" + (f" ({privilege_detail})" if privilege_detail else ""),
                        "If this credential leaks, whoever has it can do far more than the job needs.",
                        "Replace the permissions with only what the service needs."))
    if not has_owner:
        out.append(Flag("no_owner", "medium" if privilege != "normal" else "low", f"No owner assigned: {what}",
                        "Without a named owner nobody feels responsible for rotating or removing it.",
                        "Assign the person or team who uses it."))
    return out


def due_for_reminder(*, last_used_flag_codes: list[str], last_reminded: datetime | None, now: datetime, every_days: int = 30) -> bool:
    """A rotation or cleanup reminder at most once per period, and only if something is actually flagged for the owner to do."""
    if not any(c in ("unused", "old") for c in last_used_flag_codes):
        return False
    last = _aware(last_reminded)
    return last is None or now - last >= timedelta(days=every_days)
