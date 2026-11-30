"""Leaked-password module, tenant side: domains (this commit) and later exposures and settings.

Everything here needs a tenant admin AND the module switched on for the tenant (by us, with the
internal admin token). Every query filters by the caller's tenant.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.deps import get_db, get_dns, require_admin_token
from app.domains import (
    MAX_DOMAINS_PER_TENANT,
    DnsError,
    DnsResolver,
    instructions,
    new_token,
    normalize_domain,
    record_present,
)
from app.services import audit

router = APIRouter(prefix="/security")
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/leaks",
                         dependencies=[Depends(require_admin_token)])

MIN_RECHECK = timedelta(seconds=30)


def module_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not db.get(m.Tenant, user.tenant_id).leak_alerts_enabled:
        raise HTTPException(403, "the leaked-password module is not enabled for this company")
    return user


# ---------------------------------------------------------------- us: switch the module on or off
class EnabledIn(BaseModel):
    enabled: bool


@admin_router.put("")
def set_enabled(tenant_id: int, body: EnabledIn, db: Session = Depends(get_db)):
    tenant = db.get(m.Tenant, tenant_id)
    if not tenant:
        raise HTTPException(404, "tenant not found")
    if tenant.leak_alerts_enabled != body.enabled:
        tenant.leak_alerts_enabled = body.enabled
        audit(db, tenant_id, "admin", "tenant.leaks_enabled" if body.enabled
              else "tenant.leaks_disabled", "tenant", tenant_id)
        db.commit()
    return {"tenant_id": tenant_id, "leak_alerts_enabled": tenant.leak_alerts_enabled}


# ---------------------------------------------------------------- tenant admin: domains
class DomainIn(BaseModel):
    domain: str


def _out(d: m.VerifiedDomain) -> dict:
    out = {"id": d.id, "domain": d.domain, "status": d.status,
           "verified_at": d.verified_at.isoformat() if d.verified_at else None}
    if d.status != "verified":
        out["dns"] = instructions(d)
    return out


@router.get("/domains")
def list_domains(user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.VerifiedDomain).where(
        m.VerifiedDomain.tenant_id == user.tenant_id).order_by(m.VerifiedDomain.id)).all()
    return [_out(d) for d in rows]


@router.post("/domains", status_code=201)
def add_domain(body: DomainIn, user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    domain = normalize_domain(body.domain)
    if domain is None:
        raise HTTPException(422, "enter a public company domain such as example.com")
    count = db.scalar(select(func.count()).select_from(m.VerifiedDomain).where(
        m.VerifiedDomain.tenant_id == user.tenant_id)) or 0
    if count >= MAX_DOMAINS_PER_TENANT:
        raise HTTPException(409, "domain limit reached")
    if db.scalar(select(m.VerifiedDomain).where(m.VerifiedDomain.tenant_id == user.tenant_id,
                                                m.VerifiedDomain.domain == domain)):
        raise HTTPException(409, "domain already added")
    d = m.VerifiedDomain(tenant_id=user.tenant_id, domain=domain, token=new_token())
    db.add(d)
    db.flush()
    audit(db, user.tenant_id, user.email, "domain.added", "domain", d.id, domain)
    db.commit()
    return _out(d)


def _own(db: Session, user: m.User, domain_id: int) -> m.VerifiedDomain:
    d = db.scalar(select(m.VerifiedDomain).where(m.VerifiedDomain.id == domain_id,
                                                 m.VerifiedDomain.tenant_id == user.tenant_id))
    if not d:
        raise HTTPException(404, "domain not found")
    return d


@router.post("/domains/{domain_id}/verify")
def verify_domain(domain_id: int, user: m.User = Depends(module_admin),
                  db: Session = Depends(get_db), dns: DnsResolver = Depends(get_dns)):
    d = _own(db, user, domain_id)
    if d.status == "verified":
        return _out(d)
    now = m.now()
    if d.last_checked_at and now - _utc(d.last_checked_at) < MIN_RECHECK:
        raise HTTPException(429, "please wait a moment before checking again")
    d.last_checked_at = now
    db.commit()                                   # the throttle counts even if the lookup fails
    try:
        present = record_present(dns, d)
    except DnsError:
        raise HTTPException(503, "dns_unavailable") from None
    if not present:
        raise HTTPException(422, "record_not_found")
    d.status, d.verified_at = "verified", now
    audit(db, user.tenant_id, user.email, "domain.verified", "domain", d.id, d.domain)
    try:
        db.commit()
    except IntegrityError:                        # another tenant verified it first
        db.rollback()
        raise HTTPException(409, "this domain is not available") from None
    return _out(d)


@router.delete("/domains/{domain_id}")
def remove_domain(domain_id: int, user: m.User = Depends(module_admin),
                  db: Session = Depends(get_db)):
    d = _own(db, user, domain_id)
    audit(db, user.tenant_id, user.email, "domain.removed", "domain", d.id, d.domain)
    db.delete(d)
    db.commit()
    return {"deleted": True}


def _utc(dt):
    from datetime import timezone
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
