"""Validation for URLs that a person will be sent to (password-reset pages). They are set by us, not by
employees, but they end up in chat messages and emails, so a wrong one is a phishing link."""
import ipaddress
from urllib.parse import urlsplit

MAX_LENGTH = 2048
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa", ".corp")


def is_public_https_url(value: object) -> bool:
    """https, a real DNS host name, no credentials in the URL, no spaces or control characters."""
    if not isinstance(value, str) or not value.startswith("https://") or len(value) > MAX_LENGTH:
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        return False
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").lower()
        parts.port  # noqa: B018 - raises ValueError for a malformed port
    except ValueError:
        return False
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return False
    if not host or "." not in host or host == "localhost" or host.endswith(BLOCKED_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(host)
        return False                      # a raw IP address is never a legitimate reset page
    except ValueError:
        pass
    return True
