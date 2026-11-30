"""Which Bot Connector `serviceUrl` values we will call.

The serviceUrl comes from an inbound activity and becomes the base of outbound HTTPS calls that
carry our bot's access token. A forged one would be SSRF and token theft, so only known Teams hosts
are allowed (https, no credentials, plain paths). Same rules as the backend's allowlist (it checks
again before storing a conversation); extend with TEAMS_SERVICE_URL_HOSTS.
"""
import os
import re
from urllib.parse import urlsplit

DEFAULT_HOSTS = (
    "smba.trafficmanager.net",
    "smba.infra.gcc.teams.microsoft.com",
    "smba.infra.gov.teams.microsoft.us",
)
_PATH = re.compile(r"^/[A-Za-z0-9._~\-/]*$")


def allowed_hosts() -> tuple[str, ...]:
    extra = tuple(h.strip().lower() for h in os.environ.get("TEAMS_SERVICE_URL_HOSTS", "").split(",")
                  if h.strip())
    return DEFAULT_HOSTS + extra


def clean_service_url(url: str) -> str | None:
    """The normalised URL (no trailing slash), or None if it is not acceptable."""
    if not isinstance(url, str) or len(url) > 200 or any(ord(c) < 33 or ord(c) > 126 for c in url):
        return None
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return None
    if u.scheme != "https" or u.username or u.password or u.query or u.fragment:
        return None
    if (u.hostname or "").lower() not in allowed_hosts() or port not in (None, 443):
        return None
    if not _PATH.match(u.path or "/") or ".." in u.path:
        return None
    return f"https://{u.hostname.lower()}{u.path.rstrip('/')}"
