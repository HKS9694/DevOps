"""Shadow AI Guard: policy, enrolment tokens and event intake.

Privacy by construction: an event is (site, rule, action, count). The intake validates every field against fixed lists and
rejects anything else, so even a modified extension cannot make us store text. A user email in a request is only used to
find the company's own user (then forgotten); it is never stored as text.
"""
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app.security import hash_key
from app.services import audit
from app.shadow_ai import catalog as C

MAX_KEYWORDS = 50
MAX_TOKENS = 20
EVENTS_PER_HOUR = 1000
TOUCH_EVERY = timedelta(minutes=1)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")


class ShadowError(Exception):
    """kind: invalid | notice_required | too_many_tokens | not_found | rate_limited"""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(kind)
        self.kind, self.detail = kind, detail


# ---------------------------------------------------------------- policy
def policy_for(db: Session, tenant_id: int) -> m.ShadowAiPolicy:
    p = db.scalar(select(m.ShadowAiPolicy).where(m.ShadowAiPolicy.tenant_id == tenant_id))
    if p is None:
        p = m.ShadowAiPolicy(tenant_id=tenant_id)
        db.add(p)
        db.flush()
    return p


def notice_confirmed(p: m.ShadowAiPolicy) -> bool:
    return p.notice_version == C.NOTICE_VERSION and p.notice_confirmed_at is not None


def is_active(p: m.ShadowAiPolicy) -> bool:
    """The extension may do anything only when the guard is on AND the company confirmed the current notice."""
    return bool(p.enabled and notice_confirmed(p))


def rule_actions(p: m.ShadowAiPolicy) -> dict[str, str]:
    chosen = json.loads(p.rule_actions or "{}")
    return {rule: chosen.get(rule, p.default_action) for rule in C.RULES}


def admin_view(p: m.ShadowAiPolicy) -> dict:
    disabled = set(json.loads(p.sites_disabled or "[]"))
    return {"enabled": p.enabled, "active": is_active(p), "notice_version": C.NOTICE_VERSION, "notice_text": C.NOTICE_TEXT,
            "notice_confirmed": notice_confirmed(p), "notice_confirmed_by": p.notice_confirmed_by,
            "notice_confirmed_at": p.notice_confirmed_at.isoformat() if p.notice_confirmed_at else None,
            "sites": [{"id": k, "name": v["name"], "hosts": v["hosts"], "enabled": k not in disabled} for k, v in C.SITES.items()],
            "default_action": p.default_action, "rule_actions": rule_actions(p),
            "rules": [{"id": k, "label": v[0], "severity": v[1]} for k, v in C.RULES.items()],
            "keywords": json.loads(p.keywords or "[]"), "bulk_email_threshold": p.bulk_email_threshold}


def extension_view(p: m.ShadowAiPolicy) -> dict:
    """What the browser extension may know. Inert policies reveal nothing (no keywords, no sites)."""
    if not is_active(p):
        return {"enabled": False, "poll_seconds": C.POLL_SECONDS}
    disabled = set(json.loads(p.sites_disabled or "[]"))
    return {"enabled": True, "poll_seconds": C.POLL_SECONDS, "notice_version": C.NOTICE_VERSION,
            "sites": [{"id": k, "name": v["name"], "hosts": v["hosts"]} for k, v in C.SITES.items() if k not in disabled],
            "rules": rule_actions(p), "keywords": json.loads(p.keywords or "[]"), "bulk_email_threshold": p.bulk_email_threshold}


def _clean_keywords(words: list[str]) -> list[str]:
    out: list[str] = []
    for w in words:
        w = w.strip()
        if not (2 <= len(w) <= 64) or any(ord(c) < 32 or ord(c) == 127 for c in w):
            raise ShadowError("invalid", "keywords must be 2 to 64 characters without control characters")
        if w.lower() not in [x.lower() for x in out]:
            out.append(w)
    if len(out) > MAX_KEYWORDS:
        raise ShadowError("invalid", f"at most {MAX_KEYWORDS} keywords")
    return out


def update_policy(db: Session, tenant_id: int, actor: str, *, enabled: bool, confirm_notice: bool, sites_disabled: list[str],
                  default_action: str, rule_actions_in: dict[str, str], keywords: list[str], bulk_email_threshold: int) -> m.ShadowAiPolicy:
    if default_action not in C.ACTIONS_CONFIG or any(a not in C.ACTIONS_CONFIG for a in rule_actions_in.values()):
        raise ShadowError("invalid", "action must be allow, warn, mask or block")
    if any(r not in C.RULES for r in rule_actions_in) or any(s not in C.SITES for s in sites_disabled):
        raise ShadowError("invalid", "unknown rule or site")
    if not (2 <= bulk_email_threshold <= 100):
        raise ShadowError("invalid", "the email threshold must be between 2 and 100")
    kws = _clean_keywords(keywords)
    p = policy_for(db, tenant_id)
    if confirm_notice and not notice_confirmed(p):
        p.notice_version, p.notice_confirmed_by, p.notice_confirmed_at = C.NOTICE_VERSION, actor, datetime.now(timezone.utc)
        audit(db, tenant_id, actor, "shadow_ai.notice_confirmed", "shadow_ai_policy", p.id, C.NOTICE_VERSION)
    if enabled and not notice_confirmed(p):
        raise ShadowError("notice_required", "confirm that employees have been given the notice before turning the guard on")
    before = (p.enabled, p.default_action, p.rule_actions, p.sites_disabled, p.keywords, p.bulk_email_threshold)
    p.enabled, p.default_action = enabled, default_action
    p.rule_actions = json.dumps({r: a for r, a in rule_actions_in.items() if a != default_action})
    p.sites_disabled = json.dumps(sorted(set(sites_disabled)))
    p.keywords, p.bulk_email_threshold, p.updated_at = json.dumps(kws), bulk_email_threshold, datetime.now(timezone.utc)
    if before != (p.enabled, p.default_action, p.rule_actions, p.sites_disabled, p.keywords, p.bulk_email_threshold):
        # never the keywords themselves: they can be project names someone wants kept quiet
        audit(db, tenant_id, actor, "shadow_ai.policy_changed", "shadow_ai_policy", p.id,
              f"enabled={p.enabled} default={p.default_action} sites_off={len(json.loads(p.sites_disabled))} keywords={len(kws)}")
    return p


# ---------------------------------------------------------------- tokens
def create_token(db: Session, tenant_id: int, label: str, actor: str) -> tuple[m.ExtensionToken, str]:
    label = label.strip()
    if not (1 <= len(label) <= 80):
        raise ShadowError("invalid", "give the token a short label")
    active = db.scalar(select(func.count()).select_from(m.ExtensionToken).where(m.ExtensionToken.tenant_id == tenant_id,
                                                                               m.ExtensionToken.revoked_at.is_(None))) or 0
    if active >= MAX_TOKENS:
        raise ShadowError("too_many_tokens")
    plain = "ext_" + secrets.token_urlsafe(32)
    row = m.ExtensionToken(tenant_id=tenant_id, token_hash=hash_key(plain), label=label, created_by=actor)
    db.add(row)
    db.flush()
    audit(db, tenant_id, actor, "shadow_ai.token_created", "extension_token", row.id, label)
    return row, plain


def revoke_token(db: Session, tenant_id: int, token_id: int, actor: str) -> m.ExtensionToken:
    row = db.scalar(select(m.ExtensionToken).where(m.ExtensionToken.id == token_id, m.ExtensionToken.tenant_id == tenant_id))
    if row is None:
        raise ShadowError("not_found")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        audit(db, tenant_id, actor, "shadow_ai.token_revoked", "extension_token", row.id, row.label)
    return row


def token_by_secret(db: Session, plain: str) -> m.ExtensionToken | None:
    if not plain or not plain.startswith("ext_") or len(plain) > 200:
        return None
    row = db.scalar(select(m.ExtensionToken).where(m.ExtensionToken.token_hash == hash_key(plain)))
    return row if row and row.revoked_at is None else None


def touch(db: Session, row: m.ExtensionToken) -> None:
    now = datetime.now(timezone.utc)
    last = row.last_seen_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or now - last >= TOUCH_EVERY:
        row.last_seen_at = now


# ---------------------------------------------------------------- events
def ingest(db: Session, token: m.ExtensionToken, user_email: str | None, events: list[dict]) -> int:
    """Validates the whole batch (any bad field rejects all of it), then stores what is new. Returns how many were stored."""
    p = policy_for(db, token.tenant_id)
    if not is_active(p):
        raise ShadowError("invalid", "the guard is not active for this company")
    disabled = set(json.loads(p.sites_disabled or "[]"))
    for e in events:
        if e["site"] not in C.SITES or e["site"] in disabled:
            raise ShadowError("invalid", "unknown or disabled site")
        if e["rule"] == C.SITE_USE:
            if e["action"] != "seen":
                raise ShadowError("invalid", "usage events must have the action 'seen'")
        elif e["rule"] not in C.RULES or e["action"] not in C.ACTIONS_EVENT:
            raise ShadowError("invalid", "unknown rule or action")
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    recent = db.scalar(select(func.count()).select_from(m.ShadowAiEvent).where(m.ShadowAiEvent.token_id == token.id,
                                                                              m.ShadowAiEvent.created_at >= since)) or 0
    if recent + len(events) > EVENTS_PER_HOUR:
        raise ShadowError("rate_limited")
    user = None
    if user_email and EMAIL_RE.match(user_email.strip()):
        user = db.scalar(select(m.User).where(m.User.tenant_id == token.tenant_id, m.User.email == user_email.strip().lower()))
    day_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    stored = 0
    for e in events:
        if e["rule"] == C.SITE_USE:
            seen = db.scalar(select(m.ShadowAiEvent.id).where(
                m.ShadowAiEvent.tenant_id == token.tenant_id, m.ShadowAiEvent.site == e["site"], m.ShadowAiEvent.rule == C.SITE_USE,
                m.ShadowAiEvent.user_id == (user.id if user else None) if user else m.ShadowAiEvent.user_id.is_(None),
                m.ShadowAiEvent.created_at >= day_start))
            if seen:
                continue
        db.add(m.ShadowAiEvent(tenant_id=token.tenant_id, token_id=token.id, user_id=user.id if user else None, site=e["site"],
                               rule=e["rule"], action=e["action"], count=e["count"]))
        stored += 1
    return stored
