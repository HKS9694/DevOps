"""AI Agent Firewall: agents, tool rules and the authorize/decision flow. Cooperative enforcement: the firewall decides and records;
it executes nothing itself."""
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app.agents import engine as E
from app.redaction import redact_secrets
from app.security import hash_key
from app.services import audit, notify

APPROVAL_TTL = timedelta(hours=24)
MAX_AGENTS = 20
MAX_TOOLS = 100
REQUESTS_PER_HOUR = 600           # a ceiling on how often one agent may even ask
SUMMARY_LIMIT = 200
RETENTION = timedelta(days=180)
_CONTROL = re.compile(r"[\x00-\x1f\x7f​-‏‪-‮⁦-⁩]")


class AgentError(Exception):
    """kind: invalid | too_many | not_found | duplicate | rate_limited | bad_approver | conflict"""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(kind)
        self.kind, self.detail = kind, detail


def clean_summary(text: str | None) -> str:
    """Short, redacted, free of control and direction-override characters. This is all that is ever stored about an agent's arguments."""
    t = _CONTROL.sub(" ", str(text or ""))
    return redact_secrets(t).strip()[:SUMMARY_LIMIT]


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- agents and tokens
def agent_by_token(db: Session, plain: str) -> m.AiAgent | None:
    if not plain or not plain.startswith("agt_") or len(plain) > 200:
        return None
    a = db.scalar(select(m.AiAgent).where(m.AiAgent.token_hash == hash_key(plain)))
    return a if a and a.status == "active" else None


def create_agent(db: Session, tenant_id: int, actor: str, name: str, approver_email: str | None, internal: bool = False) -> tuple[m.AiAgent, str | None]:
    name = name.strip()
    if not (1 <= len(name) <= 80):
        raise AgentError("invalid", "give the agent a short name")
    if (db.scalar(select(func.count()).select_from(m.AiAgent).where(m.AiAgent.tenant_id == tenant_id)) or 0) >= MAX_AGENTS:
        raise AgentError("too_many")
    if db.scalar(select(m.AiAgent.id).where(m.AiAgent.tenant_id == tenant_id, m.AiAgent.name == name)):
        raise AgentError("duplicate")
    approver = _approver(db, tenant_id, approver_email) if approver_email else None
    plain = None if internal else "agt_" + secrets.token_urlsafe(32)
    a = m.AiAgent(tenant_id=tenant_id, name=name, token_hash=hash_key(plain or "internal:" + secrets.token_urlsafe(32)), approver_user_id=approver.id if approver else None,
                  internal=internal, created_by=actor)
    db.add(a)
    db.flush()
    audit(db, tenant_id, actor, "agent.created", "ai_agent", a.id, name)
    return a, plain


def _approver(db: Session, tenant_id: int, email: str) -> m.User:
    u = db.scalar(select(m.User).where(m.User.tenant_id == tenant_id, m.User.email == email.strip().lower()))
    if u is None:
        raise AgentError("bad_approver", "the approver must be a person in this company")
    return u


def owner_of(db: Session, agent: m.AiAgent) -> m.User | None:
    """The person on whose behalf approval requests are raised: whoever registered the agent (internal agents: the first administrator)."""
    u = db.scalar(select(m.User).where(m.User.tenant_id == agent.tenant_id, m.User.email == (agent.created_by or "").lower()))
    return u or db.scalar(select(m.User).where(m.User.tenant_id == agent.tenant_id, m.User.is_admin.is_(True)).order_by(m.User.id))


def approver_for(db: Session, agent: m.AiAgent) -> m.User | None:
    """The named approver, only if they are someone other than the owner (an owner cannot approve their own agent's requests)."""
    if agent.approver_user_id is None:
        return None
    a = db.scalar(select(m.User).where(m.User.id == agent.approver_user_id, m.User.tenant_id == agent.tenant_id))
    o = owner_of(db, agent)
    return a if a is not None and o is not None and a.id != o.id else None


# ---------------------------------------------------------------- authorize
def _used(db: Session, agent: m.AiAgent, tool: str, since: datetime) -> int:
    return db.scalar(select(func.count()).select_from(m.AgentAction).where(
        m.AgentAction.tenant_id == agent.tenant_id, m.AgentAction.agent_id == agent.id, m.AgentAction.tool == tool,
        m.AgentAction.decision.in_(("allow", "pending_approval")), m.AgentAction.created_at >= since)) or 0


def authorize(db: Session, agent: m.AiAgent, tool: str, summary: str | None, untrusted: bool) -> dict:
    now = m.now()
    asked = db.scalar(select(func.count()).select_from(m.AgentAction).where(m.AgentAction.tenant_id == agent.tenant_id, m.AgentAction.agent_id == agent.id,
                                                                            m.AgentAction.created_at >= now - timedelta(hours=1))) or 0
    if asked >= REQUESTS_PER_HOUR:
        raise AgentError("rate_limited")
    agent.last_seen_at = now
    valid = isinstance(tool, str) and bool(E.TOOL_RE.match(tool))
    row = db.scalar(select(m.AgentTool).where(m.AgentTool.tenant_id == agent.tenant_id, m.AgentTool.name == tool)) if valid else None
    rule = E.ToolRule(row.name, row.risk, row.rule, row.per_hour, row.per_day) if row else None
    approver = approver_for(db, agent)
    d = E.decide(tool, rule, bool(untrusted), _used(db, agent, tool, now - timedelta(hours=1)) if row else 0,
                 _used(db, agent, tool, now - timedelta(days=1)) if row else 0, approver is not None)
    log = m.AgentAction(tenant_id=agent.tenant_id, agent_id=agent.id, tool=tool if valid else "(invalid)", risk=row.risk if row else "", decision=d.outcome,
                        reason=d.reason, untrusted=bool(untrusted), summary=clean_summary(summary))
    db.add(log)
    db.flush()
    out = {"decision": d.outcome, "reason": d.reason, "decision_id": log.id}
    if d.outcome == "pending_approval":
        owner = owner_of(db, agent)
        t = m.Ticket(tenant_id=agent.tenant_id, requester_id=owner.id, category="security_alert", status="waiting_approval", classifier="rules",
                     text=f"AI agent '{agent.name}' wants to run '{log.tool}' ({row.risk} risk)" + (f": {log.summary}" if log.summary else "") + ". It waits for approval.")
        db.add(t)
        db.flush()
        req = m.ActionRequest(tenant_id=agent.tenant_id, ticket_id=t.id, action_type="agent_action", target_user_id=owner.id, requested_by_id=owner.id,
                              approver_id=approver.id, status="pending", expires_at=now + APPROVAL_TTL,
                              params=json.dumps({"agent_id": agent.id, "agent_name": agent.name[:80], "tool": log.tool, "risk": row.risk, "summary": log.summary}))
        db.add(req)
        db.flush()
        db.add(m.AgentApproval(tenant_id=agent.tenant_id, agent_id=agent.id, agent_action_id=log.id, action_request_id=req.id))
        audit(db, agent.tenant_id, f"agent:{agent.id}", "action.requested", "action", req.id, f"agent_action tool={log.tool} approver_id={approver.id}")
        notify(db, agent.tenant_id, approver.id, t.id, "approval_requested", req.id)
        out["expires_at"] = req.expires_at.isoformat()
    return out


def approve_agent_action(db: Session, a: m.ActionRequest) -> str:
    """Called from the approval flow on a yes. Records the decision; the agent collects it once. Nothing is executed here."""
    audit(db, a.tenant_id, "system", "agent.action_approved", "ai_agent", json.loads(a.params or "{}").get("agent_id"))
    return "Approved. The agent can now continue with this one action."


def get_decision(db: Session, agent: m.AiAgent, decision_id: int) -> dict:
    log = db.scalar(select(m.AgentAction).where(m.AgentAction.id == decision_id, m.AgentAction.tenant_id == agent.tenant_id, m.AgentAction.agent_id == agent.id))
    if log is None:
        raise AgentError("not_found")
    if log.decision != "pending_approval":
        return {"status": log.decision, "reason": log.reason}
    ap = db.scalar(select(m.AgentApproval).where(m.AgentApproval.agent_action_id == log.id, m.AgentApproval.tenant_id == agent.tenant_id))
    req = db.scalar(select(m.ActionRequest).where(m.ActionRequest.id == ap.action_request_id, m.ActionRequest.tenant_id == agent.tenant_id)) if ap else None
    if req is None:
        return {"status": "deny", "reason": "no_approval_found"}
    if req.status == "pending":
        return {"status": "pending"} if m.now() <= _aware(req.expires_at) else {"status": "expired"}
    if req.status == "done":
        if ap.consumed_at is not None:
            return {"status": "consumed"}                    # an approval lets exactly one action through
        ap.consumed_at = m.now()
        audit(db, agent.tenant_id, f"agent:{agent.id}", "agent.approval_used", "ai_agent", agent.id, log.tool)
        return {"status": "approved"}
    return {"status": "expired" if req.status == "expired" else "denied", "reason": "rejected" if req.status == "rejected" else req.status}


# ---------------------------------------------------------------- tool rules
SUGGESTED = [
    ("search_knowledge_base", "low", "allow", "Look something up"), ("draft_reply", "medium", "allow", "Write a reply for a person to send"),
    ("send_bulk_email", "high", "approve", "Email many people"), ("change_permissions", "high", "approve", "Change who can access what"),
    ("make_payment", "critical", "block", "Move money"), ("delete_user", "critical", "block", "Delete an account"), ("delete_data", "critical", "block", "Delete files or records"),
]


def upsert_tool(db: Session, tenant_id: int, actor: str, name: str, risk: str, rule: str, per_hour: int | None, per_day: int | None, description: str) -> m.AgentTool:
    if not E.TOOL_RE.match(name or ""):
        raise AgentError("invalid", "tool names are lowercase letters, digits and _ . : - (up to 64), starting with a letter")
    if not E.valid_rule(risk, rule):
        raise AgentError("invalid", "high and critical tools cannot be set to plain allow: choose require approval or block")
    for v in (per_hour, per_day):
        if v is not None and not (1 <= v <= 100000):
            raise AgentError("invalid", "limits must be between 1 and 100000")
    t = db.scalar(select(m.AgentTool).where(m.AgentTool.tenant_id == tenant_id, m.AgentTool.name == name))
    if t is None:
        if (db.scalar(select(func.count()).select_from(m.AgentTool).where(m.AgentTool.tenant_id == tenant_id)) or 0) >= MAX_TOOLS:
            raise AgentError("too_many")
        t = m.AgentTool(tenant_id=tenant_id, name=name)
        db.add(t)
    before = (t.risk, t.rule, t.per_hour, t.per_day)
    t.risk, t.rule, t.per_hour, t.per_day, t.description = risk, rule, per_hour, per_day, description.strip()[:200]
    db.flush()
    if before != (risk, rule, per_hour, per_day):
        audit(db, tenant_id, actor, "agent.tool_rule_changed", "agent_tool", t.id, f"{name} risk={risk} rule={rule}")
    return t


def delete_tool(db: Session, tenant_id: int, actor: str, name: str) -> bool:
    t = db.scalar(select(m.AgentTool).where(m.AgentTool.tenant_id == tenant_id, m.AgentTool.name == name))
    if t is None:
        return False
    audit(db, tenant_id, actor, "agent.tool_rule_removed", "agent_tool", t.id, name)
    db.delete(t)
    return True


def get_agent(db: Session, tenant_id: int, agent_id: int) -> m.AiAgent:
    a = db.scalar(select(m.AiAgent).where(m.AiAgent.id == agent_id, m.AiAgent.tenant_id == tenant_id))
    if a is None:
        raise AgentError("not_found")
    return a


def update_agent(db: Session, tenant_id: int, actor: str, agent_id: int, approver_email: str | None, status: str) -> m.AiAgent:
    if status not in ("active", "disabled"):
        raise AgentError("invalid", "status must be active or disabled")
    a = get_agent(db, tenant_id, agent_id)
    approver = _approver(db, tenant_id, approver_email) if approver_email else None
    new_id = approver.id if approver else None
    if new_id != a.approver_user_id:
        a.approver_user_id = new_id
        audit(db, tenant_id, actor, "agent.approver_changed", "ai_agent", a.id)
    if status != a.status:
        a.status = status
        audit(db, tenant_id, actor, "agent.enabled" if status == "active" else "agent.disabled", "ai_agent", a.id)
    return a


def rotate_token(db: Session, tenant_id: int, actor: str, agent_id: int) -> str:
    a = get_agent(db, tenant_id, agent_id)
    if a.internal:
        raise AgentError("conflict", "internal agents have no token")
    plain = "agt_" + secrets.token_urlsafe(32)
    a.token_hash = hash_key(plain)
    audit(db, tenant_id, actor, "agent.token_rotated", "ai_agent", a.id)
    return plain
