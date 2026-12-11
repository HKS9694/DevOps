import logging
import time
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import models as m
from app import services
from app.agents.api import router as agents_admin_router
from app.agents.gateway import router as agent_gateway_router
from app.alerts_api import router as alerts_router
from app.auth import Authn, current_user, get_authn
from app.backups.api import router as backups_router
from app.cloud_azure_api import router as cloud_azure_router
from app.cloud_cost_api import router as cloud_cost_router
from app.cloud_schedule_api import router as cloud_schedule_router
from app.compliance_api import admin_router as compliance_admin_router
from app.compliance_api import router as compliance_router
from app.dashboard_api import router as dashboard_router
from app.deps import get_db, get_provider_factory, require_admin_token
from app.enquiry_api import admin_router as enquiry_admin_router
from app.enquiry_api import router as enquiry_router
from app.integrations import ProviderFactory
from app.integrations_api import router as integrations_router
from app.keys.api import router as keys_router
from app.logging_config import request_id_var, setup_logging
from app.oidc import AuthError
from app.owner_api import router as owner_router
from app.plans_api import admin_router as plans_admin_router
from app.plans_api import router as plans_router
from app.public_api import router as public_router
from app.security import hash_key, new_api_key
from app.security_api import admin_router as security_admin_router
from app.security_api import admin_run_router as security_run_router
from app.security_api import router as security_router
from app.security_core.api import router as security_core_router
from app.services import ServiceError, audit
from app.shadow_ai.api import ext_router as shadow_ext_router
from app.shadow_ai.api import router as shadow_router
from app.tenant_status import REFUSAL, is_active
from app.watchdog_api import admin_router as watchdog_admin_router
from app.watchdog_api import router as watchdog_router

setup_logging()
log = logging.getLogger("app")
REAUTH_SECONDS = 600  # a credential-changing action needs a sign-in no older than this

app = FastAPI(title="AI Managed IT")
app.include_router(integrations_router)
app.include_router(dashboard_router)
app.include_router(security_router)
app.include_router(security_core_router)
app.include_router(agents_admin_router)
app.include_router(enquiry_router)
app.include_router(enquiry_admin_router)
app.include_router(agent_gateway_router)
app.include_router(backups_router)
app.include_router(keys_router)
app.include_router(shadow_router)
app.include_router(shadow_ext_router)
app.include_router(security_admin_router)
app.include_router(security_run_router)
app.include_router(public_router)
app.include_router(plans_router)
app.include_router(plans_admin_router)
app.include_router(compliance_router)
app.include_router(compliance_admin_router)
app.include_router(watchdog_router)
app.include_router(watchdog_admin_router)
app.include_router(cloud_schedule_router)
app.include_router(cloud_azure_router)
app.include_router(cloud_cost_router)
app.include_router(alerts_router)
app.include_router(owner_router)


@app.get("/healthz", include_in_schema=False)
def healthz():
    """Liveness: the process answers. Touches nothing else, reveals nothing."""
    return {"ok": True}


@app.get("/readyz", include_in_schema=False)
def readyz(db: Session = Depends(get_db)):
    """Readiness: the database answers. A failure is a bare 503; details stay in the logs."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        log.warning("readiness check failed")
        return JSONResponse({"ok": False}, status_code=503)
    return {"ok": True}


@app.middleware("http")
async def request_context(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex
    token = request_id_var.set(rid)
    try:
        response = await call_next(request)
        log.info("request", extra={"method": request.method, "path": request.url.path,
                                   "status": response.status_code})
        response.headers["X-Request-ID"] = rid
        response.headers["Cache-Control"] = "no-store"   # API responses are never cacheable
        return response
    finally:
        request_id_var.reset(token)


@app.exception_handler(AuthError)
async def auth_error_handler(request: Request, exc: AuthError):
    return JSONResponse(status_code=exc.status, content={"detail": exc.code})


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


def current_tenant(x_api_key: str = Header(), db: Session = Depends(get_db)) -> m.Tenant:
    t = db.scalar(select(m.Tenant).where(m.Tenant.api_key_hash == hash_key(x_api_key)))
    if not t:
        raise HTTPException(401, "invalid api key")
    if not is_active(t):
        raise HTTPException(403, REFUSAL)
    return t


class TenantIn(BaseModel):
    name: str
    admin_email: str
    admin_name: str = "Admin"


class UserIn(BaseModel):
    email: str
    name: str
    manager_email: str | None = None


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


@app.get("/me")
def me(authn: Authn = Depends(get_authn), db: Session = Depends(get_db)):
    """Who the caller is. Staff get the list of tenants they are assigned to."""
    if authn.kind == "user":
        u = authn.user
        t = db.get(m.Tenant, u.tenant_id)
        return {"kind": "user", "email": u.email, "name": u.name, "is_admin": u.is_admin,
                "tenant": {"id": t.id, "name": t.name}}
    if authn.kind == "owner":
        return {"kind": "owner", "email": authn.staff_email, "name": authn.name}
    rows = db.execute(select(m.Tenant.id, m.Tenant.name).join(
        m.StaffAssignment, m.StaffAssignment.tenant_id == m.Tenant.id).where(
        m.StaffAssignment.email == authn.staff_email).order_by(m.Tenant.name)).all()
    return {"kind": "staff", "email": authn.staff_email, "name": authn.name,
            "tenants": [{"id": i, "name": n} for i, n in rows]}


@app.post("/tenant/api-key/rotate")
def rotate_api_key(response: Response, user: m.User = Depends(current_user),
                   authn: Authn = Depends(get_authn), db: Session = Depends(get_db)):
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if authn.claims is not None:  # browser login: require a recent sign-in for this credential
        fresh = authn.claims.auth_time
        if fresh is None or time.time() - fresh > REAUTH_SECONDS:
            raise AuthError(401, "reauth_required")
    response.headers["Cache-Control"] = "no-store"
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


@app.post("/actions/{action_id}/decision")
def decide(action_id: int, body: DecisionIn, user: m.User = Depends(current_user),
           db: Session = Depends(get_db), provider_for: ProviderFactory = Depends(get_provider_factory)):
    return services.decide_action(db, user, action_id, body.approve, provider_for)
