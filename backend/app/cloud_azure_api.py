"""Azure connection, tenant side. Company admin + Cloud Watchdog switched on (same gate as AWS). Every query filters by
the caller's tenant. We never write to a customer subscription: the only Azure calls are a token request and GETs.
The client secret is encrypted before it is stored and is never returned, logged or written to the audit log."""
import re
from collections.abc import Callable
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.cloud.azure import MAX_SUBSCRIPTIONS, AzureConfig, check_read_only
from app.deps import get_azure_arm_factory, get_db
from app.integrations import ProviderError
from app.security_core import adapters
from app.services import audit
from app.watchdog_api import watchdog_admin

router = APIRouter(prefix="/security/cloud/azure")
MIN_RECHECK = timedelta(seconds=30)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
Factory = Callable[[AzureConfig], object]


def _mine(db: Session, user: m.User) -> m.CloudConnection | None:
    return db.scalar(select(m.CloudConnection).where(m.CloudConnection.tenant_id == user.tenant_id,
                                                     m.CloudConnection.provider == "azure"))


def _out(c: m.CloudConnection | None) -> dict:
    if c is None:
        return {"connected": False}
    return {"connected": c.status == "connected", "status": c.status, "directory_id": c.tenant_ref, "client_id": c.client_id,
            "subscription_ids": [s for s in c.account_refs.split(",") if s], "has_secret": bool(c.secret_enc),
            "reasons": [r for r in (c.reason or "").split(",") if r],
            "last_checked_at": c.last_checked_at.isoformat() if c.last_checked_at else None}


class AzureIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    directory_id: str = Field(max_length=253)
    client_id: str = Field(max_length=64)
    client_secret: str | None = Field(default=None, max_length=400, repr=False)    # empty on update keeps the stored one
    subscription_ids: list[str] = Field(max_length=MAX_SUBSCRIPTIONS)


@router.get("")
def get_connection(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    return _out(_mine(db, user))


@router.put("")
def put_connection(body: AzureIn, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    subs = tuple(dict.fromkeys(s.strip().lower() for s in body.subscription_ids))
    c = _mine(db, user)
    secret = (body.client_secret or "").strip()
    if c is None and not secret:
        raise HTTPException(422, "enter the client secret of your app registration")
    try:
        AzureConfig(body.directory_id.strip(), body.client_id.strip().lower(), secret or "unchanged", subs).validate()
    except ProviderError as e:
        field = str(e).split(":")[-1]
        raise HTTPException(422, {"directory_id": "enter your Entra directory (tenant) id", "client_id": "enter the application (client) id",
                                  "subscription_ids": f"enter 1 to {MAX_SUBSCRIPTIONS} subscription ids",
                                  "client_secret": "enter the client secret"}.get(field, "check the values")) from None
    csv = ",".join(subs)
    if c is None:
        c = m.CloudConnection(tenant_id=user.tenant_id, provider="azure", tenant_ref=body.directory_id.strip(),
                              client_id=body.client_id.strip().lower(), secret_enc=crypto.encrypt(secret), account_refs=csv)
        db.add(c)
        db.flush()
        audit(db, user.tenant_id, user.email, "azure.connection_added", "cloud_connection", c.id, f"{len(subs)} subscription(s)")
    else:
        changed = (c.tenant_ref, c.client_id, c.account_refs) != (body.directory_id.strip(), body.client_id.strip().lower(), csv)
        c.tenant_ref, c.client_id, c.account_refs = body.directory_id.strip(), body.client_id.strip().lower(), csv
        if secret:
            c.secret_enc = crypto.encrypt(secret)
            audit(db, user.tenant_id, user.email, "azure.secret_replaced", "cloud_connection", c.id)      # never the value
            changed = True
        if changed:
            c.status, c.reason, c.last_checked_at = "pending", None, None
            audit(db, user.tenant_id, user.email, "azure.connection_changed", "cloud_connection", c.id, f"{len(subs)} subscription(s)")
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return _out(c)


def verify_connection(db: Session, c: m.CloudConnection, factory: Factory, actor: str):
    """Reads the app's roles and checks they can only read. Updates and audits the status. Returns the Azure client
    only when the access is acceptable. Runs before every scan, not just when the customer connects."""
    subs = tuple(s for s in c.account_refs.split(",") if s)
    try:
        arm = factory(AzureConfig(c.tenant_ref, c.client_id, crypto.decrypt(c.secret_enc), subs))
    except (ProviderError, crypto.CryptoError) as e:
        c.status, c.reason = "error", "unreadable_config" if isinstance(e, crypto.CryptoError) else str(e)[:60]
        audit(db, c.tenant_id, actor, "azure.verify_failed", "cloud_connection", c.id, c.reason)
        return None
    res = check_read_only(arm, subs)
    if res.error:
        c.status, c.reason = "error", res.error
    elif not res.ok:
        c.status, c.reason = "rejected", ",".join(res.violations[:20])
    else:
        c.status, c.reason = "connected", None
    c.last_checked_at = m.now()
    ok = c.status == "connected"
    audit(db, c.tenant_id, actor, "azure.verified" if ok else "azure.verify_failed", "cloud_connection", c.id,
          "connected" if ok else f"{c.status}: {c.reason}"[:300])
    return arm if ok else None


@router.post("/verify")
def verify(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db), factory: Factory = Depends(get_azure_arm_factory)):
    c = _mine(db, user)
    if c is None:
        raise HTTPException(404, "no Azure connection")
    now = m.now()
    last = c.last_checked_at
    if last and now - (last if last.tzinfo else last.replace(tzinfo=now.tzinfo)) < MIN_RECHECK:
        raise HTTPException(429, "please wait a moment before checking again")
    ok = verify_connection(db, c, factory, user.email) is not None
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return _out(c) | {"ok": ok}


@router.delete("")
def disconnect(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    c = _mine(db, user)
    if c is None:
        raise HTTPException(404, "no Azure connection")
    audit(db, user.tenant_id, user.email, "azure.connection_removed", "cloud_connection", c.id)
    db.delete(c)
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return {"deleted": True}
