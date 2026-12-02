"""What an AI agent calls. Authenticated by the agent's own token (`X-Agent-Token`), never by a user login, and only these two routes."""
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import models as m
from app.agents import service as S
from app.deps import get_db
from app.security_core.plans import module_enabled
from app.tenant_status import REFUSAL, is_active

router = APIRouter(prefix="/agent/v1")


def current_agent(x_agent_token: str = Header(default=""), db: Session = Depends(get_db)) -> m.AiAgent:
    agent = S.agent_by_token(db, x_agent_token)
    if agent is None:
        raise HTTPException(401, "invalid agent token")
    if not is_active(db.get(m.Tenant, agent.tenant_id)):
        raise HTTPException(403, REFUSAL)
    if not module_enabled(db.get(m.Tenant, agent.tenant_id), "agent_firewall"):
        raise HTTPException(403, "the AI Agent Firewall is not included in this company's plan")
    return agent


class AuthorizeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")               # nothing but these fields is read or kept
    tool: str = Field(max_length=200)
    summary: str = Field(default="", max_length=2000)
    untrusted_input: bool = False


@router.post("/authorize")
def authorize(body: AuthorizeIn, agent: m.AiAgent = Depends(current_agent), db: Session = Depends(get_db)):
    try:
        out = S.authorize(db, agent, body.tool, body.summary, body.untrusted_input)
    except S.AgentError:
        db.rollback()
        raise HTTPException(429, "too many requests; slow down") from None
    db.commit()
    return out


@router.get("/decisions/{decision_id}")
def decision(decision_id: int, agent: m.AiAgent = Depends(current_agent), db: Session = Depends(get_db)):
    try:
        out = S.get_decision(db, agent, decision_id)
    except S.AgentError:
        raise HTTPException(404, "decision not found") from None
    db.commit()
    return out
