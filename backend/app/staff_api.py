"""Admin endpoints that decide which tenants a member of our staff may access."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.deps import get_db, require_admin_token
from app.services import audit

router = APIRouter(prefix="/admin/staff", dependencies=[Depends(require_admin_token)])


class AssignIn(BaseModel):
    tenant_ids: list[int]


@router.get("/{email}/tenants")
def get_assignments(email: str, db: Session = Depends(get_db)):
    rows = db.scalars(select(m.StaffAssignment).where(
        m.StaffAssignment.email == email.lower()).order_by(m.StaffAssignment.tenant_id)).all()
    return {"email": email.lower(), "tenant_ids": [r.tenant_id for r in rows]}


@router.put("/{email}/tenants")
def set_assignments(email: str, body: AssignIn, db: Session = Depends(get_db)):
    """Replaces the set of tenants this staff member may access (audited per tenant)."""
    email = email.lower()
    wanted = set(body.tenant_ids)
    for tid in wanted:
        if not db.get(m.Tenant, tid):
            raise HTTPException(404, f"tenant {tid} not found")
    current = {r.tenant_id: r for r in db.scalars(select(m.StaffAssignment).where(
        m.StaffAssignment.email == email))}
    for tid in wanted - current.keys():
        db.add(m.StaffAssignment(email=email, tenant_id=tid))
        audit(db, tid, "admin", "staff.assigned", "tenant", tid, f"staff={email}")
    for tid in current.keys() - wanted:
        db.delete(current[tid])
        audit(db, tid, "admin", "staff.unassigned", "tenant", tid, f"staff={email}")
    db.commit()
    return {"email": email, "tenant_ids": sorted(wanted)}
