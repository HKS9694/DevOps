import logging
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto, services
from app import models as m
from app.ai import TicketAI
from app.bot_api import router as bot_router
from app.deps import get_ai, get_db, get_provider_factory, require_admin_token
from app.integrations import ProviderFactory
from app.integrations_api import router as integrations_router
from app.logging_config import request_id_var, setup_logging
from app.security import hash_key, new_api_key
from app.services import ServiceError, audit

setup_logging()
log = logging.getLogger("app")
app = FastAPI(title="AI Managed IT")
app.include_router(bot_router)
app.include_router(integrations_router)


@app.middleware("http")
async def request_context(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex
    token = request_id_var.set(rid)
    try:
        response = await call_next(request)
        log.info("request", extra={"method": request.method, "path": request.url.path,
                                   "status": response.status_code})
        response.headers["X-Request-ID"] = rid
        return response
    finally:
        request_id_var.reset(token)


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


def current_tenant(x_api_key: str = Header(), db: Session = Depends(get_db)) -> m.Tenant:
    t = db.scalar(select(m.Tenant).where(m.Tenant.api_key_hash == hash_key(x_api_key)))
    if not t:
        raise HTTPException(401, "invalid api key")
    return t


def current_user(x_user_email: str = Header(), tenant: m.Tenant = Depends(current_tenant),
                 db: Session = Depends(get_db)) -> m.User:
    u = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id,
                                       m.User.email == x_user_email.lower()))
    if not u:
        raise HTTPException(403, "unknown user")
    return u


class TenantIn(BaseModel):
    name: str
    admin_email: str
    admin_name: str = "Admin"


class UserIn(BaseModel):
    email: str
    name: str
    manager_email: str | None = None


class TicketIn(BaseModel):
    text: str


class ActionIn(BaseModel):
    action_type: str
    target_email: str
    group_id: str | None = None
    approver_email: str | None = None


class DecisionIn(BaseModel):
    approve: bool


@app.post("/admin/tenants", status_code=201, dependencies=[Depends(require_admin_token)])
def create_tenant(body: TenantIn, db: Session = Depends(get_db)):
    key = new_api_key()
    t = m.Tenant(name=body.name, api_key_hash=hash_key(key))
    db.add(t)
    db.flush()
    admin = m.User(tenant_id=t.id, email=body.admin_email.lower(), name=body.admin_name,
                   is_admin=True)
    db.add(admin)
    db.flush()
    audit(db, t.id, "admin", "tenant.created", "tenant", t.id)
    audit(db, t.id, "admin", "user.created", "user", admin.id, "is_admin=true")
    db.commit()
    return {"id": t.id, "name": t.name, "api_key": key}  # shown once


class WorkspaceIn(BaseModel):
    tenant_id: int
    team_id: str
    bot_token: str


@app.post("/admin/slack-workspaces", status_code=201, dependencies=[Depends(require_admin_token)])
def register_slack_workspace(body: WorkspaceIn, db: Session = Depends(get_db)):
    if not db.get(m.Tenant, body.tenant_id):
        raise HTTPException(404, "tenant not found")
    if db.scalar(select(m.SlackWorkspace).where(m.SlackWorkspace.team_id == body.team_id)):
        raise HTTPException(409, "workspace already registered")
    try:
        enc = crypto.encrypt(body.bot_token)
    except crypto.CryptoError:
        raise HTTPException(503, "encryption not configured") from None
    ws = m.SlackWorkspace(tenant_id=body.tenant_id, team_id=body.team_id, bot_token_enc=enc)
    db.add(ws)
    db.flush()
    audit(db, body.tenant_id, "admin", "slack_workspace.registered", "slack_workspace", ws.id,
          f"team_id={body.team_id}")
    db.commit()
    return {"id": ws.id, "tenant_id": ws.tenant_id, "team_id": ws.team_id}


class AiIn(BaseModel):
    enabled: bool


@app.put("/admin/tenants/{tenant_id}/ai", dependencies=[Depends(require_admin_token)])
def set_tenant_ai(tenant_id: int, body: AiIn, db: Session = Depends(get_db)):
    """Tenant consent switch: only when on may redacted ticket text be sent to an LLM."""
    tenant = db.get(m.Tenant, tenant_id)
    if not tenant:
        raise HTTPException(404, "tenant not found")
    if tenant.ai_enabled != body.enabled:
        tenant.ai_enabled = body.enabled
        audit(db, tenant_id, "admin", "tenant.ai_enabled" if body.enabled else "tenant.ai_disabled",
              "tenant", tenant_id)
        db.commit()
    return {"tenant_id": tenant_id, "ai_enabled": tenant.ai_enabled}


@app.post("/tenant/api-key/rotate")
def rotate_api_key(user: m.User = Depends(current_user), db: Session = Depends(get_db)):
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    tenant = db.get(m.Tenant, user.tenant_id)
    key = new_api_key()
    tenant.api_key_hash = hash_key(key)
    audit(db, tenant.id, user.email, "apikey.rotated", "tenant", tenant.id)
    db.commit()
    return {"api_key": key}  # shown once; the old key is invalid immediately


@app.post("/users", status_code=201)
def create_user(body: UserIn, tenant: m.Tenant = Depends(current_tenant),
                db: Session = Depends(get_db)):
    manager_id = None
    if body.manager_email:
        mgr = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id,
                                             m.User.email == body.manager_email.lower()))
        if not mgr:
            raise HTTPException(404, "manager not found")
        manager_id = mgr.id
    u = m.User(tenant_id=tenant.id, email=body.email.lower(), name=body.name,
               manager_id=manager_id)
    db.add(u)
    db.flush()
    audit(db, tenant.id, "tenant", "user.created", "user", u.id)
    db.commit()
    return {"id": u.id, "email": u.email}


@app.post("/tickets", status_code=201)
def create_ticket(body: TicketIn, user: m.User = Depends(current_user),
                  db: Session = Depends(get_db), ai: TicketAI | None = Depends(get_ai)):
    return services.create_ticket(db, user, body.text, ai)


@app.get("/tickets")
def list_tickets(user: m.User = Depends(current_user), db: Session = Depends(get_db)):
    return services.list_tickets(db, user)


@app.post("/actions", status_code=201)
def create_action(body: ActionIn, user: m.User = Depends(current_user),
                  db: Session = Depends(get_db),
                  provider_for: ProviderFactory = Depends(get_provider_factory)):
    return services.create_admin_action(db, user, body.action_type, body.target_email,
                                        body.group_id, body.approver_email, provider_for)


@app.get("/identity/user-groups")
def user_groups(email: str, user: m.User = Depends(current_user), db: Session = Depends(get_db),
                provider_for: ProviderFactory = Depends(get_provider_factory)):
    return services.list_identity_groups(db, user, email, provider_for)


@app.post("/actions/{action_id}/decision")
def decide(action_id: int, body: DecisionIn, user: m.User = Depends(current_user),
           db: Session = Depends(get_db), provider_for: ProviderFactory = Depends(get_provider_factory)):
    return services.decide_action(db, user, action_id, body.approve, provider_for)
