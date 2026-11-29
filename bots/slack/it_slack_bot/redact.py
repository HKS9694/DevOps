"""Strip obvious secrets from chat text before it leaves the bot (CLAUDE.md rule 3)."""
import re

_PATTERNS = [
    # "my password is hunter2", "token: abc", "api key = abc" -> keep the label, drop the value
    (re.compile(r"(?i)\b(password|passwd|pwd|passcode|secret|token|api[ _-]?key)\b(\s*(?:is|:|=)\s*)"
                r"(\S+)"), r"\1\2[REDACTED]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]+"), "[REDACTED]"),          # Slack tokens
    (re.compile(r"\bitk_[A-Za-z0-9_\-]+"), "[REDACTED]"),               # our API keys
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),                # AWS key ids
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED]"),        # GitHub tokens
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"), "Bearer [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), "[REDACTED]"),  # JWT
]


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text
