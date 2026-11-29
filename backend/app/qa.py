"""Advisory quality scoring for resolved tickets, and the monthly per-tenant summary.

Score = weighted mix of
  - response score (50%): deterministic, from the time to resolution against QA_SLA_MINUTES
  - correctness (35%): LLM-assessed from the resolution note (correct 100 / unclear 50 / incorrect 0)
  - tone (15%): LLM-assessed 1-5 mapped to 0-100
Without an LLM assessment (no note, tenant not opted in, cap reached, repeated failures) the score is
the response score alone, marked method="rules" and correctness="not_assessed".
The LLM part is advisory and bounded: even a perfect LLM assessment cannot lift a late ticket above
50. This is a readiness/quality indicator for reports, not a verdict about any person.
"""
import math
import os
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app.ai import TicketAI
from app.llm_usage import month_bounds

W_RESPONSE, W_CORRECT, W_TONE = 0.50, 0.35, 0.15
CORRECT_POINTS = {"correct": 100, "unclear": 50, "incorrect": 0}
MAX_LLM_ATTEMPTS = 3


def sla_minutes() -> int:
    try:
        return max(1, int(os.environ.get("QA_SLA_MINUTES", "") or 240))
    except ValueError:
        return 240


def as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def response_score(seconds: int, sla_min: int | None = None) -> int:
    """100 within the SLA, falling linearly to 0 at four times the SLA."""
    sla = (sla_min or sla_minutes()) * 60
    if seconds <= sla:
        return 100
    if seconds >= 4 * sla:
        return 0
    return round(100 * (1 - (seconds - sla) / (3 * sla)))


def composite(resp: int, correctness: str, tone: int | None) -> int:
    if correctness not in CORRECT_POINTS or tone is None:
        return resp
    return round(W_RESPONSE * resp + W_CORRECT * CORRECT_POINTS[correctness]
                 + W_TONE * (tone - 1) / 4 * 100)


def _failed_attempts(db: Session, ticket_id: int) -> int:
    return db.scalar(select(func.count()).select_from(m.LLMUsage).where(
        m.LLMUsage.ticket_id == ticket_id, m.LLMUsage.purpose == "qa",
        m.LLMUsage.outcome != "ok")) or 0


def score_ticket(db: Session, t: m.Ticket, ai: TicketAI | None) -> m.TicketQA | None:
    """Scores one resolved ticket. Returns None when it should be retried later."""
    seconds = max(0, int((as_utc(t.resolved_at) - as_utc(t.created_at)).total_seconds()))
    resp = response_score(seconds)
    correctness, tone, rationale, method = "not_assessed", None, None, "rules"

    if ai and t.resolution_note:
        tenant = db.get(m.Tenant, t.tenant_id)  # always the ticket's own tenant
        res = ai.assess_resolution(db, tenant, t.id, t.text, t.resolution_note)
        if res.assessment:
            a = res.assessment
            correctness, tone, rationale, method = a.correctness, a.tone_score, a.rationale, "llm"
        elif res.reason == "breaker_open":
            return None                                   # transient: retry on a later run
        elif res.attempted and _failed_attempts(db, t.id) < MAX_LLM_ATTEMPTS:
            return None                                   # failed call: retry, up to a limit
        # tenant_opt_out / token_cap / retries exhausted: fall through to a rules-only score

    row = m.TicketQA(tenant_id=t.tenant_id, ticket_id=t.id, response_seconds=seconds,
                     response_score=resp, correctness=correctness, tone_score=tone,
                     composite=composite(resp, correctness, tone), rationale=rationale,
                     method=method)
    db.add(row)
    db.flush()
    from app.services import audit  # local import: services imports ai, qa imports services
    audit(db, t.tenant_id, "system", "qa.scored", "ticket", t.id,
          f"method={method} composite={row.composite}")
    return row


def score_unscored(db: Session, ai: TicketAI | None, limit: int = 100) -> dict:
    """Scores resolved tickets that have no QA row yet (all tenants, each with its own tenant's
    settings). Commits per ticket so a failure never loses earlier work."""
    scored = left = 0
    ids = db.scalars(
        select(m.Ticket.id).outerjoin(m.TicketQA, m.TicketQA.ticket_id == m.Ticket.id)
        .where(m.Ticket.status == "resolved", m.Ticket.resolved_at.is_not(None),
               m.TicketQA.id.is_(None)).order_by(m.Ticket.id).limit(limit)).all()
    for tid in ids:
        t = db.get(m.Ticket, tid)
        if score_ticket(db, t, ai):
            scored += 1
        else:
            left += 1
        db.commit()  # keeps usage rows of failed attempts too
    return {"scored": scored, "left_unscored": left}


def parse_month(value: str | None) -> tuple[int, int]:
    if not value:
        now = datetime.now(timezone.utc)
        return now.year, now.month
    try:
        y, mo = value.split("-")
        y, mo = int(y), int(mo)
        assert 2000 <= y <= 2100 and 1 <= mo <= 12 and len(value) == 7
        return y, mo
    except (ValueError, AssertionError):
        raise ValueError("month must look like 2026-11") from None


def _avg(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 1) if values else None


def monthly_summary(db: Session, tenant_id: int, year: int, month: int) -> dict:
    start, end = month_bounds(year, month)
    resolved = db.scalars(select(m.Ticket).where(
        m.Ticket.tenant_id == tenant_id, m.Ticket.status == "resolved",
        m.Ticket.resolved_at >= start, m.Ticket.resolved_at < end)).all()
    qa_by_ticket = {q.ticket_id: q for q in db.scalars(select(m.TicketQA).where(
        m.TicketQA.tenant_id == tenant_id,
        m.TicketQA.ticket_id.in_([t.id for t in resolved] or [-1])))}
    scored = [(t, qa_by_ticket[t.id]) for t in resolved if t.id in qa_by_ticket]
    secs = sorted(q.response_seconds for _, q in scored)
    sla = sla_minutes() * 60
    correctness: dict[str, int] = {}
    methods: dict[str, int] = {}
    cats: dict[str, list[int]] = {}
    for t, q in scored:
        correctness[q.correctness] = correctness.get(q.correctness, 0) + 1
        methods[q.method] = methods.get(q.method, 0) + 1
        cats.setdefault(t.category, []).append(q.composite)
    tones = [q.tone_score for _, q in scored if q.tone_score is not None]
    p90 = secs[max(0, math.ceil(0.9 * len(secs)) - 1)] if secs else None
    return {
        "month": f"{year:04d}-{month:02d}",
        "note": "Advisory quality indicators for reporting; not a compliance or performance verdict.",
        "sla_minutes": sla // 60,
        "tickets_resolved": len(resolved),
        "tickets_scored": len(scored),
        "unscored_resolved": len(resolved) - len(scored),
        "avg_score": _avg([q.composite for _, q in scored]),
        "avg_time_to_resolution_minutes": _avg([s / 60 for s in secs]),
        "p90_time_to_resolution_minutes": round(p90 / 60, 1) if p90 is not None else None,
        "within_sla_pct": round(100 * sum(s <= sla for s in secs) / len(secs), 1) if secs else None,
        "correctness": correctness,
        "tone_assessed": len(tones),
        "avg_tone": _avg(tones),
        "methods": methods,
        "by_category": {c: {"tickets": len(v), "avg_score": _avg(v)} for c, v in sorted(cats.items())},
    }
