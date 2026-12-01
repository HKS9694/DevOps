"""AI Agent Firewall -> shared findings and retention. Aggregated per agent, tool and reason, never one finding per request."""
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import models as m
from app.agents.service import RETENTION
from app.security_core import findings as F
from app.security_core import notify as security_notify
from app.security_core.adapters import record_scan

WINDOW = timedelta(days=7)
STALE_PENDING = timedelta(hours=12)
REASON_TEXT = {"blocked_by_rule": "a blocked tool", "rate_limited": "a tool beyond its rate limit", "unknown_tool": "a tool that is not registered",
               "invalid_tool": "a tool with an invalid name", "no_approver": "a tool that needs approval, with no approver set up"}


def sync(db: Session, tenant_id: int, now: datetime | None = None) -> list[m.SecurityFinding]:
    now = now or m.now()
    started = m.now()
    names = {a.id: a.name for a in db.scalars(select(m.AiAgent).where(m.AiAgent.tenant_id == tenant_id))}
    rows = db.execute(select(m.AgentAction.agent_id, m.AgentAction.tool, m.AgentAction.reason, m.AgentAction.risk, func.count()).where(
        m.AgentAction.tenant_id == tenant_id, m.AgentAction.decision == "deny", m.AgentAction.created_at >= now - WINDOW)
        .group_by(m.AgentAction.agent_id, m.AgentAction.tool, m.AgentAction.reason, m.AgentAction.risk)).all()
    new: list[m.SecurityFinding] = []
    live: set[str] = set()
    for agent_id, tool, reason, risk, n in rows:
        if reason not in REASON_TEXT or agent_id not in names:
            continue
        key = f"agent:{agent_id}:{tool}:{reason}"
        live.add(key)
        severity = "high" if reason == "blocked_by_rule" and risk == "critical" else "medium" if reason in ("blocked_by_rule", "unknown_tool", "no_approver") else "low"
        title = f"AI agent {names[agent_id]} tried {n} time{'s' if n != 1 else ''} to use {REASON_TEXT[reason]}: {tool}"
        row, is_new = F.upsert_finding(db, tenant_id, "agent_firewall", key, severity, title,
                                       "The firewall stopped it. An agent asking for something it must not do can mean it was fed instructions by untrusted content, or that its configuration is wrong.",
                                       "Look at the agent's recent requests in the action log. If the request was legitimate, change the tool's rule on purpose; if not, find where the instruction came from.",
                                       None, None, now=now)
        if is_new:
            new.append(row)
    stale = db.scalar(select(func.count()).select_from(m.AgentApproval).join(m.ActionRequest, m.ActionRequest.id == m.AgentApproval.action_request_id).where(
        m.AgentApproval.tenant_id == tenant_id, m.ActionRequest.status == "pending", m.ActionRequest.created_at < now - STALE_PENDING)) or 0
    if stale:
        live.add("agent:pending")
        row, is_new = F.upsert_finding(db, tenant_id, "agent_firewall", "agent:pending", "medium", f"{stale} agent request{'s' if stale != 1 else ''} waiting for approval for over 12 hours",
                                       "An agent that cannot get a decision is stuck, and people may be tempted to approve in a hurry.", "Open Approvals and decide, or change who approves for the agent.", None, None, now=now)
        if is_new:
            new.append(row)
    for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == "agent_firewall",
                                                        m.SecurityFinding.status.in_(F.ACTIVE))):
        if f.dedupe_key not in live:
            F.mark_fixed(db, tenant_id, "agent_firewall", f.dedupe_key, now=now)
    security_notify.queue_instant(db, tenant_id, new)
    record_scan(db, tenant_id, "agent_firewall", "done", started, None, len(new))
    return new


def purge(db: Session, now: datetime | None = None) -> int:
    """Deletes log rows past retention (the database trigger allows exactly this and nothing else)."""
    cutoff = (now or m.now()) - RETENTION
    old = select(m.AgentAction.id).where(m.AgentAction.created_at < cutoff)
    db.execute(delete(m.AgentApproval).where(m.AgentApproval.agent_action_id.in_(old)))
    n = db.execute(delete(m.AgentAction).where(m.AgentAction.created_at < cutoff)).rowcount
    db.commit()
    return n
