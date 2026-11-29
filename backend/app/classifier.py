"""Rule-based classifier (stays as fallback for any future LLM classifier)."""

CATEGORIES = ("password_reset", "access_request", "hardware", "software", "other")

RULES = [
    ("password_reset", ("password", "locked out", "can't log in", "cannot log in", "forgot")),
    ("access_request", ("access to", "permission", "add me to", "shared drive")),
    ("hardware", ("laptop", "keyboard", "mouse", "monitor", "screen")),
    ("software", ("install", "license", "software", "outlook", "excel")),
]


def classify(text: str) -> str:
    t = text.lower()
    for category, words in RULES:
        if any(w in t for w in words):
            return category
    return "other"
