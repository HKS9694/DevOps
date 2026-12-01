"""Product A's built-in AI assistant is the firewall's first customer. Its only abilities are classifying a ticket and scoring a resolution note
(it has no tools that change anything), so each use is a low-risk tool call. Companies on a plan with the firewall see every call in the action log and can
stop it with a rule; everyone else is unaffected. The ticket text is never sent to the firewall: the summary is empty."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.agents import service as S
from app.security_core.plans import module_enabled

NAME = "EsyIT Manage assistant (built in)"
LEGACY_NAME = "Helpdesk assistant (built in)"        # the name before the product was named; renamed in place
TOOLS = {"classify_ticket": "Reads a new ticket and picks a category", "assess_resolution": "Scores a resolution note for the quality report"}


def ensure_agent(db: Session, tenant: m.Tenant) -> m.AiAgent:
    a = db.scalar(select(m.AiAgent).where(m.AiAgent.tenant_id == tenant.id, m.AiAgent.name.in_((NAME, LEGACY_NAME))).order_by(m.AiAgent.id))
    if a is not None:
        if a.name != NAME and not db.scalar(select(m.AiAgent.id).where(m.AiAgent.tenant_id == tenant.id, m.AiAgent.name == NAME)):
            a.name = NAME
        return a
    admin = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id, m.User.is_admin.is_(True)).order_by(m.User.id))
    a, _ = S.create_agent(db, tenant.id, admin.email if admin else "system", NAME, None, internal=True)
    for tool, desc in TOOLS.items():                      # registered once, when the agent is first created; later changes are the company's
        if db.scalar(select(m.AgentTool.id).where(m.AgentTool.tenant_id == tenant.id, m.AgentTool.name == tool)) is None:
            S.upsert_tool(db, tenant.id, "system", tool, "low", "allow", None, None, desc)
    return a


def gate(db: Session, tenant: m.Tenant, tool: str) -> str | None:
    """None if the assistant may go ahead, otherwise a short reason. Any problem here fails closed (the caller falls back to rules)."""
    if not module_enabled(tenant, "agent_firewall"):
        return None
    try:
        agent = ensure_agent(db, tenant)
        if agent.status != "active":
            return "agent_disabled"
        # the text of the ticket is untrusted content, so the call is declared as such; the summary stays empty on purpose
        out = S.authorize(db, agent, tool, "", True)
        return None if out["decision"] == "allow" else out["reason"]
    except S.AgentError as e:
        return e.kind
    except Exception:  # noqa: BLE001 - never let a firewall problem stop a ticket from being created
        return "firewall_error"
