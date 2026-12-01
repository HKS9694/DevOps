"""Shadow AI Guard -> shared findings, usage numbers and retention.

Findings are aggregated per site and rule, never per person: "Aadhaar numbers were typed into ChatGPT 4 times in
14 days" helps the company decide on policy; naming an employee is a disciplinary matter this product stays out of."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import models as m
from app.security_core import findings as F
from app.security_core import notify as security_notify
from app.security_core.adapters import record_scan
from app.shadow_ai import catalog as C

WINDOW = timedelta(days=14)
RETENTION = timedelta(days=90)
BLOCKED = ("blocked", "cancelled", "masked")


def _now() -> datetime:
    return datetime.now(timezone.utc)



def sync(db: Session, tenant_id: int, now: datetime | None = None) -> list[m.SecurityFinding]:
    """One finding per (site, rule) with a rule hit in the last 14 days; findings with no hits for 14 days become fixed."""
    now = now or _now()
    started = now
    since = now - WINDOW
    hits = db.execute(select(m.ShadowAiEvent.site, m.ShadowAiEvent.rule, func.sum(m.ShadowAiEvent.count),
                             func.count(func.distinct(m.ShadowAiEvent.user_id)))
                      .where(m.ShadowAiEvent.tenant_id == tenant_id, m.ShadowAiEvent.created_at >= since,
                             m.ShadowAiEvent.rule != C.SITE_USE)
                      .group_by(m.ShadowAiEvent.site, m.ShadowAiEvent.rule)).all()
    new: list[m.SecurityFinding] = []
    live: set[str] = set()
    for site, rule, total, _users in hits:
        if rule not in C.RULES or site not in C.SITES:
            continue
        label, severity = C.RULES[rule]
        key = f"shadow:{site}:{rule}"
        live.add(key)
        title = f"{label} detected in a message to {C.SITES[site]['name']} ({int(total)} times in 14 days)"
        why = ("Employees are pasting company or personal data into an AI service the company does not control. "
               "What they send there may be stored or used by that service under its own terms.")
        fix = "Decide whether this site may be used for such data; set the rule to block in the policy and remind your team of the AI-use guidance."
        f, is_new = F.upsert_finding(db, tenant_id, "shadow_ai", key, severity, title, why, fix, None, None, now=now)
        if is_new:
            new.append(f)
    for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == "shadow_ai",
                                                        m.SecurityFinding.status.in_(F.ACTIVE))):
        if f.dedupe_key not in live:
            F.mark_fixed(db, tenant_id, "shadow_ai", f.dedupe_key, now=now)
    security_notify.queue_instant(db, tenant_id, new)
    record_scan(db, tenant_id, "shadow_ai", "ok", started, new=len(new))
    return new


def usage(db: Session, tenant_id: int, days: int = 30, now: datetime | None = None) -> dict:
    """Aggregate numbers only: which AI sites are used, how often rules fired, what happened. No names."""
    since = (now or _now()) - timedelta(days=days)
    base = [m.ShadowAiEvent.tenant_id == tenant_id, m.ShadowAiEvent.created_at >= since]
    sites = []
    for site, info in C.SITES.items():
        users = db.scalar(select(func.count(func.distinct(m.ShadowAiEvent.user_id))).where(*base, m.ShadowAiEvent.site == site)) or 0
        seen_days = db.scalar(select(func.count()).select_from(m.ShadowAiEvent).where(
            *base, m.ShadowAiEvent.site == site, m.ShadowAiEvent.rule == C.SITE_USE)) or 0
        hits = db.scalar(select(func.coalesce(func.sum(m.ShadowAiEvent.count), 0)).where(
            *base, m.ShadowAiEvent.site == site, m.ShadowAiEvent.rule != C.SITE_USE)) or 0
        if users or seen_days or hits:
            sites.append({"site": site, "name": info["name"], "people": users, "visits": seen_days, "rule_hits": int(hits)})
    rules = [{"rule": r, "label": C.RULES[r][0], "count": int(c), "blocked": 0}
             for r, c in db.execute(select(m.ShadowAiEvent.rule, func.sum(m.ShadowAiEvent.count)).where(
                 *base, m.ShadowAiEvent.rule != C.SITE_USE).group_by(m.ShadowAiEvent.rule)).all() if r in C.RULES]
    for row in rules:
        row["blocked"] = int(db.scalar(select(func.coalesce(func.sum(m.ShadowAiEvent.count), 0)).where(
            *base, m.ShadowAiEvent.rule == row["rule"], m.ShadowAiEvent.action.in_(BLOCKED))) or 0)
    sites.sort(key=lambda s: (-s["rule_hits"], -s["people"]))
    rules.sort(key=lambda r: -r["count"])
    return {"days": days, "sites": sites, "rules": rules}


def purge(db: Session, now: datetime | None = None) -> int:
    n = db.execute(delete(m.ShadowAiEvent).where(m.ShadowAiEvent.created_at < (now or _now()) - RETENTION)).rowcount
    db.commit()
    return n
