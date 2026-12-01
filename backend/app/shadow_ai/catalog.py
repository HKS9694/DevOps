"""What the Shadow AI Guard knows about: the AI sites it may run on, the detection rules, the actions, and the
employee notice. The same lists are compiled into the browser extension (extension/src/catalog.ts); a test keeps them identical.

The extension never sends text: an event is only a site, a rule, an action and a count."""

SITES: dict[str, dict] = {
    "chatgpt": {"name": "ChatGPT", "hosts": ["chatgpt.com", "chat.openai.com"]},
    "claude": {"name": "Claude", "hosts": ["claude.ai"]},
    "gemini": {"name": "Gemini", "hosts": ["gemini.google.com"]},
    "copilot": {"name": "Microsoft Copilot", "hosts": ["copilot.microsoft.com"]},
    "perplexity": {"name": "Perplexity", "hosts": ["www.perplexity.ai", "perplexity.ai"]},
    "deepseek": {"name": "DeepSeek", "hosts": ["chat.deepseek.com"]},
    "mistral": {"name": "Le Chat (Mistral)", "hosts": ["chat.mistral.ai"]},
}

# rule id -> (label, severity used for findings)
RULES: dict[str, tuple[str, str]] = {
    "pan": ("Indian PAN number", "high"),
    "aadhaar": ("Aadhaar number", "high"),
    "card": ("Payment card number", "high"),
    "api_key": ("API key or secret", "high"),
    "bulk_email": ("Many email addresses", "medium"),
    "keyword": ("Company keyword", "medium"),
}
SITE_USE = "site_use"                      # a usage event (once a day per site), not a rule hit
ACTIONS_CONFIG = ("allow", "warn", "mask", "block")
# what actually happened in the browser
ACTIONS_EVENT = ("allowed", "warned", "proceeded", "cancelled", "masked", "blocked")
DEFAULT_ACTION = "warn"
DEFAULT_BULK_EMAILS = 5
POLL_SECONDS = 900

NOTICE_VERSION = "2026-12-v1"
NOTICE_TEXT = (
    "[PLACEHOLDER - pending legal review] Your employer has turned on the Shadow AI Guard browser extension. While you use the AI websites "
    "it lists, the extension checks what you type or paste on your own device for sensitive data (for example payment card numbers, "
    "national ID numbers, passwords and keys, and long lists of email addresses). It can warn you, hide the sensitive part, or stop the "
    "message. Your employer's administrators see which AI tools are used, how often, and which kinds of rule were triggered. The text "
    "you write is never sent to your employer or to us. The extension does nothing on other websites. Ask your administrator if you "
    "have questions."
)
