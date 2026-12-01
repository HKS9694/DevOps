"""Plans: we set a company's plan with the admin token; the company admin can see what it includes."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.deps import get_db, require_admin_token
from app.security_core.plans import ALL, PLAN_MODULES, PLANS, enabled_modules
from app.services import audit

router = APIRouter()
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/plan", dependencies=[Depends(require_admin_token)])


class PlanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str


def _out(t: m.Tenant) -> dict:
    return {"plan": t.plan, "plan_modules": list(PLAN_MODULES.get(t.plan, ())), "enabled_modules": enabled_modules(t), "all_modules": list(ALL)}


@admin_router.get("")
def get_plan(tenant_id: int, db: Session = Depends(get_db)):
    t = db.get(m.Tenant, tenant_id)
    if not t:
        raise HTTPException(404, "tenant not found")
    return {"tenant_id": tenant_id, **_out(t)}


@admin_router.put("")
def set_plan(tenant_id: int, body: PlanIn, db: Session = Depends(get_db)):
    if body.plan not in PLANS:
        raise HTTPException(422, f"plan must be one of: {', '.join(PLANS)}")
    t = db.get(m.Tenant, tenant_id)
    if not t:
        raise HTTPException(404, "tenant not found")
    if t.plan != body.plan:
        old, t.plan = t.plan, body.plan
        audit(db, tenant_id, "admin", "tenant.plan_changed", "tenant", tenant_id, f"{old}->{body.plan}")
        db.commit()
    return {"tenant_id": tenant_id, **_out(t)}


@router.get("/security/plan")
def my_plan(user: m.User = Depends(current_user), db: Session = Depends(get_db)):
    """What this company's plan includes (any signed-in user may see it; the dashboard uses it to show or hide pages)."""
    return _out(db.get(m.Tenant, user.tenant_id))
