"""The real connectors for alert destinations. Added kind by kind; a kind without one here is "not available" and its alerts wait.

Every connector sends only what an admin may see (severity, title, area, the first line of "why it matters", our link).
Secrets are used to authenticate and are never put in a message, an error or a log line."""
import hashlib
import hmac
import json
import time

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


def build_connectors(http: Http | None = None) -> dict[str, Connector]:
    http = http or SafeHttp()
    return {"slack": SlackConnector(http), "teams": TeamsConnector(http), "webhook": WebhookConnector(http)}
