"""Leaked-password module, tenant side: domains (this commit) and later exposures and settings.

Everything here needs a tenant admin AND the module switched on for the tenant (by us, with the
internal admin token). Every query filters by the caller's tenant.
"""
import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.breach import BreachSource
from app.deps import get_breach_source, get_db, get_dns, require_admin_token
from app.domains import (
    MAX_DOMAINS_PER_TENANT,
    DnsError,
    DnsResolver,
    instructions,
    new_token,
    normalize_domain,
    record_present,
    token_expired,
    token_expires_at,
)
from app.leaks import scan_all
from app.security_core import adapters
from app.security_core.plans import module_enabled
from app.services import audit

router = APIRouter(prefix="/security")
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/leaks",
                         dependencies=[Depends(require_admin_token)])

admin_run_router = APIRouter(dependencies=[Depends(require_admin_token)])

MIN_RECHECK = timedelta(seconds=30)


def module_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "leaks"):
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
        exp = token_expires_at(d)
        out["token_expires_at"] = exp.isoformat() if exp else None
        out["token_expired"] = token_expired(d)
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
    if token_expired(d, now):
        raise HTTPException(410, "token_expired")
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
        db.flush()                                # the one-verified-owner rule is enforced by the database here
        adapters.sync_assets(db, user.tenant_id)
        db.commit()
    except IntegrityError:                        # another tenant verified it first
        db.rollback()
        raise HTTPException(409, "this domain is not available") from None
    return _out(d)


@router.post("/domains/{domain_id}/renew")
def renew_domain_token(domain_id: int, user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    """A new token (and a fresh week) for a domain that is not verified. The old record no longer matches."""
    d = _own(db, user, domain_id)
    if d.status == "verified":
        raise HTTPException(409, "domain already verified")
    d.token, d.created_at, d.last_checked_at = new_token(), m.now(), None
    audit(db, user.tenant_id, user.email, "domain.token_renewed", "domain", d.id, d.domain)
    db.commit()
    return _out(d)


@router.delete("/domains/{domain_id}")
def remove_domain(domain_id: int, user: m.User = Depends(module_admin),
                  db: Session = Depends(get_db)):
    d = _own(db, user, domain_id)
    audit(db, user.tenant_id, user.email, "domain.removed", "domain", d.id, d.domain)
    db.delete(d)
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return {"deleted": True}


def _utc(dt):
    from datetime import timezone
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- settings: what happens after an alert
class SettingsIn(BaseModel):
    notify_users: bool = False       # tell the affected employee (and let them see the ticket)
    auto_reset: bool = False         # raise a password-reset request for their manager to approve
    revoke_sessions: bool = False    # also sign them out everywhere once that reset is approved


def _settings(t: m.Tenant) -> dict:
    return {"notify_users": t.leak_notify_users, "auto_reset": t.leak_auto_reset,
            "revoke_sessions": t.leak_revoke_sessions}


@router.get("/settings")
def get_settings(user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    return _settings(db.get(m.Tenant, user.tenant_id))


@router.put("/settings")
def put_settings(body: SettingsIn, user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    t = db.get(m.Tenant, user.tenant_id)
    if body.revoke_sessions and not body.auto_reset:
        raise HTTPException(422, "revoke_sessions only applies to automatic reset requests")
    new = {"leak_notify_users": body.notify_users, "leak_auto_reset": body.auto_reset,
           "leak_revoke_sessions": body.revoke_sessions}
    if any(getattr(t, k) != v for k, v in new.items()):
        for k, v in new.items():
            setattr(t, k, v)
        audit(db, t.id, user.email, "leaks.settings_changed", "tenant", t.id,
              json.dumps(_settings(t), sort_keys=True))
        db.commit()
    return _settings(t)


# ---------------------------------------------------------------- exposures
def _exposure_out(e: m.Exposure) -> dict:
    return {"id": e.id, "email": e.email, "breach": e.breach_name, "breach_date": e.breach_date,
            "data_classes": json.loads(e.data_classes), "severity": e.severity, "status": e.status,
            "first_seen_at": e.first_seen_at.isoformat() if e.first_seen_at else None}


@router.get("/exposures")
def list_exposures(response: Response, severity: str | None = None, status: str | None = None,
                   limit: int = 50, offset: int = 0, user: m.User = Depends(module_admin),
                   db: Session = Depends(get_db)):
    if severity not in (None, "high", "medium", "low") or status not in (None, "new", "acknowledged"):
        raise HTTPException(422, "unknown filter")
    if not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid paging")
    where = [m.Exposure.tenant_id == user.tenant_id]
    if severity:
        where.append(m.Exposure.severity == severity)
    if status:
        where.append(m.Exposure.status == status)
    total = db.scalar(select(func.count()).select_from(m.Exposure).where(*where)) or 0
    rows = db.scalars(select(m.Exposure).where(*where).order_by(m.Exposure.id.desc())
                      .limit(limit).offset(offset)).all()
    response.headers["X-Total-Count"] = str(total)
    return [_exposure_out(e) for e in rows]


@router.post("/exposures/{exposure_id}/acknowledge")
def acknowledge(exposure_id: int, user: m.User = Depends(module_admin), db: Session = Depends(get_db)):
    e = db.scalar(select(m.Exposure).where(m.Exposure.id == exposure_id,
                                           m.Exposure.tenant_id == user.tenant_id))
    if not e:
        raise HTTPException(404, "exposure not found")
    if e.status != "acknowledged":
        e.status = "acknowledged"
        audit(db, user.tenant_id, user.email, "exposure.acknowledged", "exposure", e.id, e.breach_name)
        adapters.sync_exposures(db, user.tenant_id)
        db.commit()
    return _exposure_out(e)


# ---------------------------------------------------------------- us: run the scan now
@admin_run_router.post("/admin/leaks/run")
def run_scan(db: Session = Depends(get_db), dns: DnsResolver = Depends(get_dns),
             source: BreachSource | None = Depends(get_breach_source)):
    """Runs the daily scan (also `python -m app.jobs leaks`). Inert without a configured source."""
    if source is None:
        raise HTTPException(503, "no breach data source configured")
    return scan_all(db, source, dns)
