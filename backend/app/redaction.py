"""Removes secrets (and, for LLM calls, personal identifiers) from free text.

Two levels:
- redact_secrets: passwords, tokens, keys, card numbers. Applied to every ticket text and note
  before it is stored or classified (CLAUDE.md rule 3: never store secrets).
- redact_for_llm: redact_secrets + emails and phone numbers. Applied to anything sent to an LLM
  (data minimisation: the model never needs identities).

Redaction is best effort and errs towards masking; it cannot recognise every secret, so users are
also told not to share credentials in chat.
"""
import re

MASK = "[REDACTED]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)

_LABELLED = re.compile(
    r"""(?ix)\b(password|passwd|pwd|passcode|passphrase|secret|token|api[ _-]?key|apikey|
        client[ _-]?secret|access[ _-]?key|credentials?|otp|verification[ ]code|mfa[ ]code|
        2fa[ ]code)\b(["']?\s*(?:is|are|was|:|=|->)\s*)("[^"]*"|'[^']*'|\S+)""")

# Ordinary words that follow "password is ..." in a normal sentence: not secrets.
_NOT_SECRETS = {
    "not", "incorrect", "wrong", "expired", "locked", "reset", "the", "a", "an", "invalid",
    "working", "broken", "required", "missing", "being", "still", "too", "no", "never", "always",
    "forgotten", "changed", "rejected", "accepted", "correct", "fine", "ok", "okay", "disabled",
    "enabled", "blocked", "stuck", "failing", "failed", "unknown", "empty", "blank", "same",
    "different", "old", "new", "temporary", "valid", "rejected", "expiring", "unavailable"}

_TOKEN_SHAPES = [
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]+"),                      # Slack
    re.compile(r"\bitk_[A-Za-z0-9_\-]+"),                           # our API keys
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                   # AWS key ids
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),                    # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),                        # OpenAI/Anthropic style
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                      # Google API keys
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),  # JWT
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{16,}=*"),
]
_URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/:@]+:[^\s/@]+@")
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=\-])[A-Za-z0-9+/_=\-]{32,}(?![A-Za-z0-9+/_=\-])")
_UUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_CARD = re.compile(r"(?<![\d])(?:\d[ -]?){13,19}(?![\d])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<![\w])\+?\d[\d ().\-]{7,}\d(?![\w])")


def _labelled(m: re.Match) -> str:
    value = m.group(3)
    if value.strip(".,;:!?\"'").lower() in _NOT_SECRETS:
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{MASK}"


def _long_token(m: re.Match) -> str:
    s = m.group(0)
    if _UUID.match(s) or not (re.search(r"\d", s) and re.search(r"[A-Za-z]", s)):
        return s  # GUIDs (group ids) and plain long words are not secrets
    return MASK


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def _card(m: re.Match) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    return MASK if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)


def redact_secrets(text: str) -> str:
    text = _PRIVATE_KEY.sub(MASK, text)
    text = _URL_CREDS.sub(lambda m: f"{m.group(1)}{MASK}@", text)
    text = _LABELLED.sub(_labelled, text)
    for shape in _TOKEN_SHAPES:
        text = shape.sub(MASK, text)
    text = _LONG_TOKEN.sub(_long_token, text)
    return _CARD.sub(_card, text)


def redact_for_llm(text: str) -> str:
    text = redact_secrets(text)
    text = _EMAIL.sub("[EMAIL]", text)
    return _PHONE.sub("[PHONE]", text)
