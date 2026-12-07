"""Alert destinations: where a company wants its security alerts to go (a ticket in their ticketing tool, or a chat channel).

What a destination needs is described once, here (`KINDS`): the fields, which of them are secrets, and which web
addresses are acceptable. Secrets (API tokens, passwords, webhook URLs that act as a password) are encrypted before they are
stored and are never returned, logged or written to the audit log; the rest is kept in plain text so the settings page can show it.

Addresses are checked before anything is stored, and again before every send (see `senders`): https only, a public host, and
for the named tools the vendor's own domain, so a destination cannot be used to make our servers call something inside our network.
"""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

SEVERITIES = ("low", "medium", "high", "critical")
MAX_DESTINATIONS = 10


class DestinationError(Exception):
    """`field` names the input that is wrong; `message` is shown to the admin (never contains a secret)."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field, self.message = field, message


@dataclass(frozen=True)
class Field_:
    name: str
    label: str
    secret: bool = False
    required: bool = True
    default: str = ""
    kind: str = "text"                  # text | url | choice
    choices: tuple[str, ...] = ()
    help: str = ""


@dataclass(frozen=True)
class Kind:
    key: str
    label: str
    group: str                          # ticket | chat | webhook
    fields: tuple[Field_, ...]
    hosts: tuple[str, ...] = ()         # allowed host suffixes for the address fields; empty = any public https host


ZOHO_REGIONS = ("com", "eu", "in", "com.au", "jp", "ca", "sa", "uk")

KINDS: dict[str, Kind] = {k.key: k for k in (
    Kind("jira", "Jira Cloud", "ticket", (
        Field_("site_url", "Jira site address", kind="url", help="For example https://yourcompany.atlassian.net"),
        Field_("email", "Account email", help="The Jira user the tickets are created as"),
        Field_("api_token", "API token", secret=True, help="Create it at id.atlassian.com under Security, API tokens"),
        Field_("project_key", "Project key", help="For example SEC"),
        Field_("issue_type", "Issue type", required=False, default="Task"),
    ), hosts=("atlassian.net",)),
    Kind("servicenow", "ServiceNow", "ticket", (
        Field_("instance_url", "Instance address", kind="url", help="For example https://yourcompany.service-now.com"),
        Field_("username", "User name", help="A user that may create incidents"),
        Field_("password", "Password", secret=True),
    ), hosts=("service-now.com",)),
    Kind("zoho_desk", "Zoho Desk", "ticket", (
        Field_("region", "Zoho data centre", kind="choice", choices=ZOHO_REGIONS, default="com"),
        Field_("org_id", "Organisation id"),
        Field_("department_id", "Department id"),
        Field_("client_id", "Client id"),
        Field_("client_secret", "Client secret", secret=True),
        Field_("refresh_token", "Refresh token", secret=True),
    )),
    Kind("webhook", "Webhook (any tool)", "webhook", (
        Field_("url", "Address to send to", kind="url", help="We send a signed JSON message to this https address"),
    )),
    Kind("slack", "Slack", "chat", (
        Field_("webhook_url", "Incoming webhook address", kind="url", secret=True,
               help="Slack, Apps, Incoming Webhooks, add one for the channel"),
    ), hosts=("hooks.slack.com",)),
    Kind("teams", "Microsoft Teams", "chat", (
        Field_("webhook_url", "Workflow / webhook address", kind="url", secret=True,
               help="In the Teams channel add a Workflows (or Incoming Webhook) connector and copy its address"),
    ), hosts=("webhook.office.com", "logic.azure.com", "powerplatform.com", "office.com")),
)}

_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,19}$")
_HOST_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def blocked_ip(ip: str) -> bool:
    """True for any address that must never be called: private, loopback, link-local, multicast, reserved, unspecified."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not a.is_global or a.is_multicast


def check_url(value: str, field: str, hosts: tuple[str, ...] = ()) -> str:
    """Return the cleaned https address, or raise DestinationError. No network access here (the address is resolved at send time)."""
    v = (value or "").strip()
    if len(v) > 600 or any(c.isspace() or ord(c) < 32 for c in v):
        raise DestinationError(field, "enter a valid https address")
    u = urlsplit(v)
    host = (u.hostname or "").lower().rstrip(".")
    try:
        port = u.port
    except ValueError:
        port = -1
    if u.scheme != "https" or not host or u.username or u.password or port not in (None, 443):
        raise DestinationError(field, "enter a valid https address (https:// only, no user name or port)")
    try:
        ipaddress.ip_address(host)
        raise DestinationError(field, "use the web address with a name, not an IP number")
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(_HOST_LABEL.match(x) for x in labels) or host.endswith((".local", ".internal", ".localhost", ".lan", ".home", ".corp")) or host == "localhost":
        raise DestinationError(field, "enter a public web address")
    if hosts and not any(host == h or host.endswith("." + h) for h in hosts):
        raise DestinationError(field, "that address is not one of this tool's own addresses (it should end with " + hosts[0] + ")")
    return v


def _clean(f: Field_, kind: Kind, raw: object) -> str:
    v = (raw if isinstance(raw, str) else "").strip()
    if not v:
        return f.default
    if len(v) > 600 or any(ord(c) < 32 for c in v):
        raise DestinationError(f.name, "check this value")
    if f.kind == "url":
        return check_url(v, f.name, kind.hosts)
    if f.kind == "choice" and v not in f.choices:
        raise DestinationError(f.name, "choose one of the listed values")
    return v


def split_config(kind_key: str, values: dict, keep_secrets: dict | None = None) -> tuple[dict, dict]:
    """Validate `values` for a kind and split it into (plain fields, secret fields).

    A blank secret keeps the one in `keep_secrets` (an update); a blank secret with nothing to keep is an error. Unknown fields are rejected."""
    kind = KINDS.get(kind_key)
    if kind is None:
        raise DestinationError("kind", "choose one of the listed tools")
    names = {f.name for f in kind.fields}
    for k in values or {}:
        if k not in names:
            raise DestinationError(str(k)[:20] if _KEY.match(str(k)) else "config", "this field is not used by this tool")
    plain: dict[str, str] = {}
    secret: dict[str, str] = {}
    for f in kind.fields:
        v = _clean(f, kind, (values or {}).get(f.name))
        if f.secret:
            v = v or (keep_secrets or {}).get(f.name, "")
            if not v and f.required:
                raise DestinationError(f.name, "enter " + f.label.lower())
            if v:
                secret[f.name] = v
        else:
            if not v and f.required:
                raise DestinationError(f.name, "enter " + f.label.lower())
            if v:
                plain[f.name] = v
    return plain, secret


def check_rule(min_severity: str, modules: list[str], allowed_modules: tuple[str, ...]) -> tuple[str, list[str]]:
    if min_severity not in SEVERITIES:
        raise DestinationError("min_severity", "choose low, medium, high or critical")
    mods = list(dict.fromkeys(modules or []))
    if not mods:
        raise DestinationError("modules", "choose at least one area")
    if any(x not in allowed_modules for x in mods):
        raise DestinationError("modules", "choose from the listed areas")
    return min_severity, mods


def describe() -> list[dict]:
    """The form description the settings page draws (no secrets are involved)."""
    return [{"key": k.key, "label": k.label, "group": k.group,
             "fields": [{"name": f.name, "label": f.label, "secret": f.secret, "required": f.required, "default": f.default,
                         "kind": f.kind, "choices": list(f.choices), "help": f.help} for f in k.fields]} for k in KINDS.values()]
