"""API Key Watch endpoints (company admin, plan with the `keys` module)."""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.deps import get_aws_connector, get_db, get_provider_factory
from app.keys import flags as FL
from app.keys import service as S
from app.security_core.plans import module_enabled
from app.services import audit

router = APIRouter(prefix="/security/keys")
ERRORS = {"not_found": (404, "key not found"), "no_owner": (409, "assign an owner first"), "pending": (409, "a request for this key is already waiting for approval"),
          "no_approver": (409, "the owner has no manager who can approve; ask a human on the IT team to handle it"),
          "not_active": (409, "only an active key can be disabled"), "bad_owner": (422, "that person is not in this company"),
          "invalid": (422, f"days must be between {FL.LIMITS[0]} and {FL.LIMITS[1]}")}


def _fail(e: S.KeyError_):
    status, msg = ERRORS[e.kind]
    raise HTTPException(status, msg) from None


def keys_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "keys"):
        raise HTTPException(403, "API Key Watch is not included in this company's plan")
    return user


def _out(k: m.ManagedKey, s: m.KeySettings, owners: dict[int, m.User], now) -> dict:
    owner = owners.get(k.owner_user_id) if k.owner_user_id else None
    return {"id": k.id, "source": k.source, "label": k.label, "name": k.name, "kind": k.kind, "status": k.status,
            "created": k.created_src_at.isoformat() if k.created_src_at else None, "last_used": k.last_used_at.isoformat() if k.last_used_at else None,
            "privilege": k.privilege, "privilege_detail": k.privilege_detail,
            "owner": {"id": owner.id, "name": owner.name, "email": owner.email} if owner else None,
            "flags": [{"code": f.code, "severity": f.severity, "title": f.title, "why": f.why, "fix": f.fix} for f in S.key_flags(k, s, now)]}


@router.get("")
def inventory(flag: str | None = None, source: str | None = None, response: Response = None, limit: int = 50, offset: int = 0,
              user: m.User = Depends(keys_admin), db: Session = Depends(get_db)):
    if (flag not in (None, *FL.FLAGS)) or (source not in (None, *S.SOURCES)) or not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid filter")
    s = S.settings_for(db, user.tenant_id)
    now = m.now()
    rows = db.scalars(select(m.ManagedKey).where(m.ManagedKey.tenant_id == user.tenant_id, m.ManagedKey.status != "gone").order_by(m.ManagedKey.id)).all()
    owners = {u.id: u for u in db.scalars(select(m.User).where(m.User.tenant_id == user.tenant_id))}
    items = [_out(k, s, owners, now) for k in rows if source in (None, k.source)]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    items.sort(key=lambda i: (min((rank[f["severity"]] for f in i["flags"]), default=9), i["id"]))
    if flag:
        items = [i for i in items if any(f["code"] == flag for f in i["flags"])]
    response.headers["X-Total-Count"] = str(len(items))
    db.commit()
    return items[offset:offset + limit]


@router.get("/summary")
def summary(user: m.User = Depends(keys_admin), db: Session = Depends(get_db)):
    s = S.settings_for(db, user.tenant_id)
    now = m.now()
    rows = db.scalars(select(m.ManagedKey).where(m.ManagedKey.tenant_id == user.tenant_id, m.ManagedKey.status != "gone")).all()
    counts = {c: 0 for c in FL.FLAGS}
    for k in rows:
        for f in S.key_flags(k, s, now):
            counts[f.code] += 1
    sources = [{"type": x.type, "status": x.status, "reason": x.reason, "last_synced_at": x.last_synced_at.isoformat() if x.last_synced_at else None}
               for x in db.scalars(select(m.KeySource).where(m.KeySource.tenant_id == user.tenant_id).order_by(m.KeySource.id))]
    db.commit()
    return {"total": len(rows), "flags": counts, "sources": sources, "unused_days": s.unused_days, "rotate_days": s.rotate_days}


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    unused_days: int
    rotate_days: int


@router.put("/settings")
def put_settings(body: SettingsIn, user: m.User = Depends(keys_admin), db: Session = Depends(get_db)):
    try:
        s = S.update_settings(db, user.tenant_id, user.email, body.unused_days, body.rotate_days)
        S.raise_findings(db, user.tenant_id, m.now())
    except S.KeyError_ as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"unused_days": s.unused_days, "rotate_days": s.rotate_days}


@router.post("/sync")
def sync_now(user: m.User = Depends(keys_admin), db: Session = Depends(get_db), aws=Depends(get_aws_connector),
             provider_for=Depends(get_provider_factory)):
    out = S.sync(db, user.tenant_id, aws, provider_for)
    audit(db, user.tenant_id, user.email, "keys.sync_requested", "tenant", user.tenant_id, f"sources={out['sources']} failed={out['failed']}")
    db.commit()
    return out


class OwnerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner_email: str | None = None


@router.put("/{key_id}/owner")
def set_owner(key_id: int, body: OwnerIn, user: m.User = Depends(keys_admin), db: Session = Depends(get_db)):
    try:
        k = S.assign_owner(db, user.tenant_id, key_id, body.owner_email, user.email)
    except S.KeyError_ as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"id": k.id, "owner_user_id": k.owner_user_id}


@router.post("/{key_id}/disable-request", status_code=201)
def disable_request(key_id: int, user: m.User = Depends(keys_admin), db: Session = Depends(get_db)):
    """Only creates an approval request for the owner's manager. Nothing is changed in any cloud or directory."""
    try:
        a = S.request_disable(db, user, key_id)
    except S.KeyError_ as e:
        db.rollback()
        _fail(e)
    db.commit()
    return {"action_id": a.id, "status": a.status, "approver_id": a.approver_id, "expires_at": a.expires_at.isoformat()}
