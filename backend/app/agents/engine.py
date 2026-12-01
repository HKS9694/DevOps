"""The firewall's decision. A pure function: it looks only at the registered rule for the tool, the rate-limit counters and two booleans.
It never looks at the arguments or any text, so nothing an agent read (a ticket, an email, a web page) can change the outcome."""
import re
from dataclasses import dataclass
from typing import NamedTuple

RISKS = ("low", "medium", "high", "critical")
RULES = ("allow", "approve", "block")
TOOL_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")          # lowercase ASCII only: no look-alike letters, spaces, slashes or invisible characters
DEFAULTS = {"low": "allow", "medium": "allow", "high": "approve", "critical": "block"}
DEFAULT_LIMITS = {"low": (None, None), "medium": (60, 500), "high": (10, 50), "critical": (None, None)}


@dataclass(frozen=True)
class ToolRule:
    name: str
    risk: str
    rule: str
    per_hour: int | None = None
    per_day: int | None = None


class Decision(NamedTuple):
    outcome: str          # allow | deny | pending_approval
    reason: str           # short code, safe to show


def effective_rule(risk: str, rule: str) -> str:
    """High and critical tools can never be plain 'allow': the stored rule is raised to approval if someone stored it that way."""
    if risk in ("high", "critical") and rule == "allow":
        return "approve"
    return rule


def valid_rule(risk: str, rule: str) -> bool:
    return risk in RISKS and rule in RULES and not (risk in ("high", "critical") and rule == "allow")


def decide(tool: str, rule: ToolRule | None, untrusted: bool, used_hour: int, used_day: int, approver_available: bool) -> Decision:
    if not isinstance(tool, str) or not TOOL_RE.match(tool):
        return Decision("deny", "invalid_tool")
    if rule is None or rule.name != tool or rule.risk not in RISKS or rule.rule not in RULES:
        return Decision("deny", "unknown_tool")                        # default deny
    eff = effective_rule(rule.risk, rule.rule)
    if eff == "block":
        return Decision("deny", "blocked_by_rule")
    if rule.per_hour is not None and used_hour >= rule.per_hour:
        return Decision("deny", "rate_limited")
    if rule.per_day is not None and used_day >= rule.per_day:
        return Decision("deny", "rate_limited")
    needs = eff == "approve" or (untrusted and rule.risk != "low")
    if not needs:
        return Decision("allow", "allowed")
    if not approver_available:
        return Decision("deny", "no_approver")
    return Decision("pending_approval", "untrusted_input" if eff == "allow" else "approval_required")
