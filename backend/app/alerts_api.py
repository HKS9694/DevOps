"""Alert destinations, tenant side: where a company's security alerts go (ticketing tools, chat channels, a webhook).

Company admin only, with at least one Secure Watch module on. Every query filters by the caller's tenant. Secrets are encrypted
and never returned, logged or written to the audit log (the audit text names the destination and what changed, nothing more)."""
import json
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.alerts import delivery as D2
from app.alerts import destinations as D
from app.auth import current_user
from app.deps import get_alert_connectors, get_db
from app.security_core.plans import enabled_modules
from app.services import audit

router = APIRouter(prefix="/security/alerts")


def alerts_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not enabled_modules(db.get(m.Tenant, user.tenant_id)):
        raise HTTPException(403, "EsySecure Watch is not enabled for this company")
    return user


def _mine(db: Session, user: m.User, dest_id: int) -> m.AlertDestination:
    d = db.scalar(select(m.AlertDestination).where(m.AlertDestination.id == dest_id, m.AlertDestination.tenant_id == user.tenant_id))
    if d is None:
        raise HTTPException(404, "destination not found")
    return d


def _secrets(d: m.AlertDestination) -> dict:
    try:
        return json.loads(crypto.decrypt(d.secret_enc)) if d.secret_enc else {}
    except (crypto.CryptoError, ValueError):
        return {}


def _out(d: m.AlertDestination) -> dict:
    kind = D.KINDS[d.kind]
    have = _secrets(d)
    return {"id": d.id, "kind": d.kind, "kind_label": kind.label, "group": kind.group, "name": d.name, "enabled": d.enabled,
            "config": json.loads(d.public_json or "{}"), "secrets_set": {f.name: f.name in have for f in kind.fields if f.secret},
            "min_severity": d.min_severity, "modules": [x for x in d.modules.split(",") if x],
            "last_ok_at": d.last_ok_at.isoformat() if d.last_ok_at else None, "last_error": d.last_error,
            "created_at": d.created_at.isoformat()}


class DestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=12)
    name: str = Field(max_length=80)
    config: dict[str, str] = Field(default_factory=dict, repr=False)        # holds secrets: never shown in logs or errors
    min_severity: str = "high"
    modules: list[str] = Field(default_factory=list, max_length=12)
    enabled: bool = True


def _fail(e: D.DestinationError):
    raise HTTPException(422, {e.field: e.message})


def _name(v: str) -> str:
    v = (v or "").strip()
    if not v or any(ord(c) < 32 for c in v):
        raise HTTPException(422, {"name": "give this destination a name"})
    return v


@router.get("/destinations")
def list_destinations(user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.AlertDestination).where(m.AlertDestination.tenant_id == user.tenant_id).order_by(m.AlertDestination.id))
    return {"destinations": [_out(d) for d in rows], "kinds": D.describe(), "modules": list(enabled_modules(db.get(m.Tenant, user.tenant_id))),
            "severities": list(D.SEVERITIES), "max": D.MAX_DESTINATIONS}


@router.post("/destinations", status_code=201)
def add_destination(body: DestIn, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    count = len(db.scalars(select(m.AlertDestination.id).where(m.AlertDestination.tenant_id == user.tenant_id)).all())
    if count >= D.MAX_DESTINATIONS:
        raise HTTPException(409, {"name": f"at most {D.MAX_DESTINATIONS} destinations"})
    name = _name(body.name)
    try:
        plain, secret = D.split_config(body.kind, body.config)
        sev, mods = D.check_rule(body.min_severity, body.modules, tuple(enabled_modules(db.get(m.Tenant, user.tenant_id))))
    except D.DestinationError as e:
        _fail(e)
    signing = None
    if body.kind == "webhook":
        signing = secrets.token_urlsafe(32)               # shown once, so the receiver can check our signature
        secret["signing_secret"] = signing
    d = m.AlertDestination(tenant_id=user.tenant_id, kind=body.kind, name=name, public_json=json.dumps(plain),
                           secret_enc=crypto.encrypt(json.dumps(secret)), min_severity=sev, modules=",".join(mods), enabled=body.enabled)
    db.add(d)
    db.flush()
    audit(db, user.tenant_id, user.email, "alert_destination.added", "alert_destination", d.id, f"{d.kind}: {name}"[:200])
    db.commit()
    return _out(d) | ({"signing_secret": signing} if signing else {})


@router.put("/destinations/{dest_id}")
def update_destination(dest_id: int, body: DestIn, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    d = _mine(db, user, dest_id)
    if body.kind != d.kind:
        raise HTTPException(422, {"kind": "the tool cannot be changed; add a new destination instead"})
    name = _name(body.name)
    keep = _secrets(d)
    try:
        plain, secret = D.split_config(d.kind, body.config, keep_secrets=keep)
        sev, mods = D.check_rule(body.min_severity, body.modules, tuple(enabled_modules(db.get(m.Tenant, user.tenant_id))))
    except D.DestinationError as e:
        _fail(e)
    if "signing_secret" in keep:
        secret["signing_secret"] = keep["signing_secret"]
    replaced = sorted(k for k in secret if k != "signing_secret" and secret[k] != keep.get(k))
    d.name, d.public_json, d.secret_enc = name, json.dumps(plain), crypto.encrypt(json.dumps(secret))
    d.min_severity, d.modules, d.enabled = sev, ",".join(mods), body.enabled
    d.last_error = None
    audit(db, user.tenant_id, user.email, "alert_destination.changed", "alert_destination", d.id, f"{d.kind}: {name}"[:200])
    if replaced:
        audit(db, user.tenant_id, user.email, "alert_destination.secret_replaced", "alert_destination", d.id, ", ".join(replaced)[:200])   # field names, never values
    db.commit()
    return _out(d)


class EnabledIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


@router.put("/destinations/{dest_id}/enabled")
def set_enabled(dest_id: int, body: EnabledIn, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    d = _mine(db, user, dest_id)
    if d.enabled != body.enabled:
        d.enabled = body.enabled
        audit(db, user.tenant_id, user.email, "alert_destination.resumed" if body.enabled else "alert_destination.paused", "alert_destination", d.id, d.name[:200])
    db.commit()
    return _out(d)


@router.delete("/destinations/{dest_id}")
def remove_destination(dest_id: int, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    d = _mine(db, user, dest_id)
    db.execute(delete(m.AlertDelivery).where(m.AlertDelivery.destination_id == d.id, m.AlertDelivery.tenant_id == user.tenant_id))
    audit(db, user.tenant_id, user.email, "alert_destination.removed", "alert_destination", d.id, f"{d.kind}: {d.name}"[:200])
    db.delete(d)
    db.commit()
    return {"removed": True}


TEST_MIN_GAP = timedelta(seconds=10)


@router.post("/destinations/{dest_id}/test")
def test_destination(dest_id: int, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db),
                     connectors: dict = Depends(get_alert_connectors)):
    """Send one clearly marked test message (for a ticketing tool: a test ticket) right now and say what happened."""
    d = _mine(db, user, dest_id)
    now = m.now()
    last = db.scalar(select(m.AlertDelivery.created_at).where(m.AlertDelivery.tenant_id == user.tenant_id, m.AlertDelivery.destination_id == d.id,
                                                              m.AlertDelivery.mode == "test").order_by(m.AlertDelivery.id.desc()).limit(1))
    if last and now - (last if last.tzinfo else last.replace(tzinfo=now.tzinfo)) < TEST_MIN_GAP:
        raise HTTPException(429, "please wait a moment before testing again")
    row = m.AlertDelivery(tenant_id=user.tenant_id, destination_id=d.id, finding_id=None, mode="test")
    db.add(row)
    db.flush()
    ok = D2.attempt(db, row, connectors, now)
    if not ok and row.status == "queued":               # a test never waits for a retry: report it as failed
        row.status = "failed"
    audit(db, user.tenant_id, user.email, "alert_destination.tested", "alert_destination", d.id, f"{d.kind}: {'ok' if ok else row.reason}"[:200])
    db.commit()
    return {"ok": ok, "reason": row.reason, "external_ref": row.external_ref} | _out(d)


@router.get("/destinations/{dest_id}/deliveries")
def deliveries(dest_id: int, user: m.User = Depends(alerts_admin), db: Session = Depends(get_db)):
    d = _mine(db, user, dest_id)
    rows = db.execute(select(m.AlertDelivery, m.SecurityFinding.title, m.SecurityFinding.severity)
                      .outerjoin(m.SecurityFinding, (m.SecurityFinding.id == m.AlertDelivery.finding_id) & (m.SecurityFinding.tenant_id == m.AlertDelivery.tenant_id))
                      .where(m.AlertDelivery.tenant_id == user.tenant_id, m.AlertDelivery.destination_id == d.id)
                      .order_by(m.AlertDelivery.id.desc()).limit(20)).all()
    return [{"id": r.id, "mode": r.mode, "status": r.status, "attempts": r.attempts, "reason": r.reason, "external_ref": r.external_ref,
             "finding_id": r.finding_id, "title": title, "severity": sev, "created_at": r.created_at.isoformat(),
             "sent_at": r.sent_at.isoformat() if r.sent_at else None} for r, title, sev in rows]
