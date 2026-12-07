"""The real connectors for alert destinations. Added kind by kind; a kind without one here is "not available" and its alerts wait.

Every connector sends only what an admin may see (severity, title, area, the first line of "why it matters", our link).
Secrets are used to authenticate and are never put in a message, an error or a log line."""
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import urlencode

from app.alerts import destinations as D
from app.alerts.http import Http, SafeHttp, check_status
from app.alerts.model import Alert, Config, Connector, SendError

AREA = {"leaks": "Leaked passwords", "cloud": "Cloud Watchdog", "keys": "API keys", "backups": "Backups", "shadow_ai": "Shadow AI",
        "agent_firewall": "AI agents", "compliance": "Readiness", "test": "Test"}


def _json(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()


def _url(cfg: Config, field: str) -> str:
    v = cfg.secret.get(field) or cfg.public.get(field) or ""
    if not v:
        raise SendError("bad_address")
    return v


def headline(a: Alert) -> str:
    return f"[{a.severity.upper()}] {a.title}" if not a.test else a.title


class SlackConnector:
    def __init__(self, http: Http):
        self.http = http

    @staticmethod
    def _esc(t: str) -> str:
        return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def send(self, cfg: Config, a: Alert) -> str | None:
        lines = [f"*{self._esc(headline(a))}*", f"{AREA.get(a.module, a.module)}" + (f" · {self._esc(a.why)}" if a.why else "")]
        if a.link:
            lines.append(f"<{a.link}|Open in EsySecure Watch>")
        r = self.http.request("POST", _url(cfg, "webhook_url"), {"Content-Type": "application/json"}, _json({"text": "\n".join(lines)}),
                              D.KINDS["slack"].hosts)
        check_status(r)
        return None


class TeamsConnector:
    def __init__(self, http: Http):
        self.http = http

    def send(self, cfg: Config, a: Alert) -> str | None:
        body = [{"type": "TextBlock", "text": headline(a), "weight": "Bolder", "size": "Medium", "wrap": True},
                {"type": "TextBlock", "text": AREA.get(a.module, a.module) + (f" · {a.why}" if a.why else ""), "wrap": True, "isSubtle": True}]
        card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4", "body": body}
        if a.link:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in EsySecure Watch", "url": a.link}]
        msg = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
        check_status(self.http.request("POST", _url(cfg, "webhook_url"), {"Content-Type": "application/json"}, _json(msg), D.KINDS["teams"].hosts))
        return None


class WebhookConnector:
    """A signed JSON message: header X-EsySecure-Signature is sha256= HMAC of "<timestamp>.<body>" with the destination's
    signing secret, and X-EsySecure-Timestamp is that timestamp (so a receiver can refuse old copies)."""

    def __init__(self, http: Http, clock=time.time):
        self.http, self.clock = http, clock

    def send(self, cfg: Config, a: Alert) -> str | None:
        ts = str(int(self.clock()))
        body = _json({"event": "test" if a.test else "security_alert", "severity": a.severity, "title": a.title, "area": a.module,
                      "why": a.why, "link": a.link, "finding_id": a.finding_id, "sent_at": int(ts)})
        key = (cfg.secret.get("signing_secret") or "").encode()
        sig = hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers = {"Content-Type": "application/json", "X-EsySecure-Timestamp": ts, "X-EsySecure-Signature": "sha256=" + sig,
                   "User-Agent": "EsySecure-Watch"}
        check_status(self.http.request("POST", _url(cfg, "url"), headers, body))
        return None


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def ticket_text(a: Alert) -> tuple[str, str]:
    """Subject and body for a ticket: severity, area, title, why-it-matters first line and our link. Nothing else."""
    subject = ("[EsySecure Watch] " + (f"{a.severity.upper()}: " if not a.test else "") + a.title)[:240]
    lines = [f"Area: {AREA.get(a.module, a.module)}", f"Severity: {a.severity}"] if not a.test else []
    if a.why:
        lines.append(a.why)
    if a.link:
        lines.append(f"Details and the fix steps: {a.link}")
    lines.append("Advisory information from automated checks. Created by EsySecure Watch.")
    return subject, "\n".join(lines)


def _ref(r, *path) -> str | None:
    d = r.json()
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
    return str(d)[:80] if d else None


class JiraConnector:
    def __init__(self, http: Http):
        self.http = http

    def send(self, cfg: Config, a: Alert) -> str | None:
        site = cfg.public.get("site_url", "").rstrip("/")
        subject, text = ticket_text(a)
        adf = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in text.split("\n")]}
        fields = {"project": {"key": cfg.public.get("project_key", "")}, "issuetype": {"name": cfg.public.get("issue_type") or "Task"},
                  "summary": subject[:250], "description": adf, "labels": ["esysecure-watch"] + ([a.module] if not a.test else ["test"])}
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "Authorization": _basic(cfg.public.get("email", ""), cfg.secret.get("api_token", ""))}
        r = check_status(self.http.request("POST", site + "/rest/api/3/issue", headers, _json({"fields": fields}), D.KINDS["jira"].hosts))
        return _ref(r, "key")


class ServiceNowConnector:
    URGENCY = {"critical": "1", "high": "2", "medium": "3", "low": "3"}

    def __init__(self, http: Http):
        self.http = http

    def send(self, cfg: Config, a: Alert) -> str | None:
        base = cfg.public.get("instance_url", "").rstrip("/")
        subject, text = ticket_text(a)
        u = self.URGENCY.get(a.severity, "3")
        body = {"short_description": subject, "description": text, "urgency": u, "impact": u}
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "Authorization": _basic(cfg.public.get("username", ""), cfg.secret.get("password", ""))}
        r = check_status(self.http.request("POST", base + "/api/now/table/incident", headers, _json(body), D.KINDS["servicenow"].hosts))
        return _ref(r, "result", "number")


class ZohoDeskConnector:
    """Zoho Desk needs a short-lived access token made from the refresh token. Zoho limits how often tokens may be made,
    so a token is kept in memory (never stored) until shortly before it expires."""
    PRIORITY = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low"}

    def __init__(self, http: Http, clock=time.time):
        self.http, self.clock = http, clock
        self._tokens: dict[tuple[str, str], tuple[str, float]] = {}

    def _token(self, cfg: Config) -> str:
        region = cfg.public.get("region", "com")
        key = (region, cfg.secret.get("client_id") or cfg.public.get("client_id", ""))
        cached = self._tokens.get(key)
        if cached and cached[1] > self.clock():
            return cached[0]
        form = urlencode({"refresh_token": cfg.secret.get("refresh_token", ""), "client_id": cfg.public.get("client_id", ""),
                          "client_secret": cfg.secret.get("client_secret", ""), "grant_type": "refresh_token"}).encode()
        r = self.http.request("POST", f"https://accounts.zoho.{region}/oauth/v2/token", {"Content-Type": "application/x-www-form-urlencoded"}, form,
                              (f"accounts.zoho.{region}",))
        if r.status in (400, 401):
            raise SendError("auth_failed")
        data = check_status(r).json()
        tok = data.get("access_token") if isinstance(data, dict) else None
        if not tok:
            raise SendError("auth_failed")
        self._tokens[key] = (tok, self.clock() + 50 * 60)
        return tok

    def send(self, cfg: Config, a: Alert) -> str | None:
        region = cfg.public.get("region", "com")
        subject, text = ticket_text(a)
        body = {"subject": subject, "description": text.replace("\n", "<br>"), "departmentId": cfg.public.get("department_id", ""),
                "priority": self.PRIORITY.get(a.severity, "Medium"), "contact": {"lastName": "EsySecure Watch"}, "channel": "Web"}
        tok = self._token(cfg)
        headers = {"Content-Type": "application/json", "Authorization": f"Zoho-oauthtoken {tok}", "orgId": cfg.public.get("org_id", "")}
        try:
            r = check_status(self.http.request("POST", f"https://desk.zoho.{region}/api/v1/tickets", headers, _json(body), (f"desk.zoho.{region}",)))
        except SendError as e:
            if e.code == "auth_failed":
                self._tokens.pop((region, cfg.public.get("client_id", "")), None)       # a refused token is dropped
            raise
        return _ref(r, "ticketNumber")


def build_connectors(http: Http | None = None) -> dict[str, Connector]:
    http = http or SafeHttp()
    return {"slack": SlackConnector(http), "teams": TeamsConnector(http), "webhook": WebhookConnector(http), "jira": JiraConnector(http),
            "servicenow": ServiceNowConnector(http), "zoho_desk": ZohoDeskConnector(http)}
