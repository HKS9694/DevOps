"""AI Agent Firewall: administration (company admin, plan with the `agent_firewall` module). The agents themselves use /agent/v1."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models as m
from app.agents import engine as E
from app.agents import service as S
from app.auth import current_user
from app.deps import get_db
from app.security_core.plans import module_enabled

router = APIRouter(prefix="/security/agents")
ERRORS = {"invalid": 422, "too_many": 409, "not_found": 404, "duplicate": 409, "bad_approver": 422, "conflict": 409, "rate_limited": 429}
MESSAGES = {"too_many": "limit reached", "not_found": "not found", "duplicate": "an agent with that name already exists", "conflict": "not possible"}


def _fail(e: S.AgentError):
    raise HTTPException(ERRORS[e.kind], e.detail or MESSAGES.get(e.kind, "invalid")) from None


def agents_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "agent_firewall"):
        raise HTTPException(403, "the AI Agent Firewall is not included in this company's plan")
    return user


def _agent_out(db: Session, a: m.AiAgent) -> dict:
    since = m.now() - timedelta(days=7)
    counts = dict(db.execute(select(m.AgentAction.decision, func.count()).where(m.AgentAction.tenant_id == a.tenant_id, m.AgentAction.agent_id == a.id,
                                                                                 m.AgentAction.created_at >= since).group_by(m.AgentAction.decision)).all())
    ap = db.scalar(select(m.User).where(m.User.id == a.approver_user_id, m.User.tenant_id == a.tenant_id)) if a.approver_user_id else None
    return {"id": a.id, "name": a.name, "status": a.status, "internal": a.internal, "approver": {"name": ap.name, "email": ap.email} if ap else None,
            "approver_ok": S.approver_for(db, a) is not None, "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            "week": {"allow": counts.get("allow", 0), "deny": counts.get("deny", 0), "pending_approval": counts.get("pending_approval", 0)}}


class AgentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    approver_email: str | None = None


class AgentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approver_email: str | None = None
    status: str = "active"


class ToolIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    risk: str
    rule: str
    per_hour: int | None = Field(default=None)
    per_day: int | None = Field(default=None)
    description: str = Field(default="", max_length=200)


def _tool_out(t: m.AgentTool) -> dict:
    return {"name": t.name, "risk": t.risk, "rule": t.rule, "effective_rule": E.effective_rule(t.risk, t.rule), "per_hour": t.per_hour, "per_day": t.per_day, "description": t.description}


# ---- tools first: fixed paths must come before /{agent_id}
@router.get("/tools")
def list_tools(user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.AgentTool).where(m.AgentTool.tenant_id == user.tenant_id).order_by(m.AgentTool.name)).all()
    return {"tools": [_tool_out(t) for t in rows], "suggested": [{"name": n, "risk": r, "rule": u, "description": d} for n, r, u, d in S.SUGGESTED]}


@router.put("/tools/{name}")
def put_tool(name: str, body: ToolIn, user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    try:
        t = S.upsert_tool(db, user.tenant_id, user.email, name, body.risk, body.rule, body.per_hour, body.per_day, body.description)
    except S.AgentError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return _tool_out(t)


@router.delete("/tools/{name}")
def remove_tool(name: str, user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    if not S.delete_tool(db, user.tenant_id, user.email, name):
        raise HTTPException(404, "tool not found")
    db.commit()
    return {"removed": name}


@router.get("/actions")
def actions(response: Response, agent_id: int | None = None, tool: str | None = None, decision: str | None = None, limit: int = 50, offset: int = 0,
            user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    if decision not in (None, "allow", "deny", "pending_approval") or not (1 <= limit <= 200) or offset < 0 or (tool is not None and len(tool) > 64):
        raise HTTPException(422, "invalid filter")
    q = select(m.AgentAction).where(m.AgentAction.tenant_id == user.tenant_id)
    if agent_id is not None:
        q = q.where(m.AgentAction.agent_id == agent_id)
    if tool:
        q = q.where(m.AgentAction.tool == tool)
    if decision:
        q = q.where(m.AgentAction.decision == decision)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(m.AgentAction.id.desc()).limit(limit).offset(offset)).all()
    names = {a.id: a.name for a in db.scalars(select(m.AiAgent).where(m.AiAgent.tenant_id == user.tenant_id))}
    response.headers["X-Total-Count"] = str(total)
    return [{"id": r.id, "agent": names.get(r.agent_id, ""), "agent_id": r.agent_id, "tool": r.tool, "risk": r.risk, "decision": r.decision, "reason": r.reason,
             "untrusted": r.untrusted, "summary": r.summary, "at": r.created_at.isoformat()} for r in rows]


@router.get("/summary")
def summary(user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    since = m.now() - timedelta(days=7)
    counts = dict(db.execute(select(m.AgentAction.decision, func.count()).where(m.AgentAction.tenant_id == user.tenant_id, m.AgentAction.created_at >= since)
                             .group_by(m.AgentAction.decision)).all())
    pending = db.scalar(select(func.count()).select_from(m.AgentApproval).join(m.ActionRequest, m.ActionRequest.id == m.AgentApproval.action_request_id).where(
        m.AgentApproval.tenant_id == user.tenant_id, m.ActionRequest.status == "pending")) or 0
    agents = db.scalar(select(func.count()).select_from(m.AiAgent).where(m.AiAgent.tenant_id == user.tenant_id, m.AiAgent.status == "active")) or 0
    return {"agents": agents, "week": {"requests": sum(counts.values()), "allowed": counts.get("allow", 0), "blocked": counts.get("deny", 0),
                                       "sent_for_approval": counts.get("pending_approval", 0)}, "waiting_for_approval": pending}


@router.get("")
def list_agents(user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    return [_agent_out(db, a) for a in db.scalars(select(m.AiAgent).where(m.AiAgent.tenant_id == user.tenant_id).order_by(m.AiAgent.id))]


@router.post("", status_code=201)
def create_agent(body: AgentIn, user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    """The agent token is shown ONCE, here. We keep only its hash."""
    try:
        a, token = S.create_agent(db, user.tenant_id, user.email, body.name, body.approver_email)
    except S.AgentError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return _agent_out(db, a) | {"token": token}


@router.put("/{agent_id}")
def update_agent(agent_id: int, body: AgentUpdate, user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    try:
        a = S.update_agent(db, user.tenant_id, user.email, agent_id, body.approver_email, body.status)
    except S.AgentError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return _agent_out(db, a)


@router.post("/{agent_id}/token")
def new_token(agent_id: int, user: m.User = Depends(agents_admin), db: Session = Depends(get_db)):
    """A new token replaces the old one at once (the old one stops working). Shown once."""
    try:
        token = S.rotate_token(db, user.tenant_id, user.email, agent_id)
    except S.AgentError as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"token": token}
