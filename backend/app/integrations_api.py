"""Admin endpoints that register, list and delete a tenant's identity-provider integration.

All protected by the internal admin token. Credentials are encrypted before storage and are never
returned, logged or written to the audit log. A tenant has at most one identity provider.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.deps import get_db, require_admin_token
from app.google import DEFAULT_RECOVERY_URL, GoogleConfig
from app.integrations import ProviderError
from app.m365 import DEFAULT_SSPR_URL, M365Config
from app.provider_factory import encode_google_config, encode_m365_config
from app.services import audit

router = APIRouter(prefix="/admin/tenants/{tenant_id}/integrations",
                   dependencies=[Depends(require_admin_token)])


class M365In(BaseModel):
    directory_id: str
    client_id: str
    client_secret: str
    sspr_url: str = DEFAULT_SSPR_URL


class GoogleIn(BaseModel):
    client_email: str
    private_key: str
    admin_email: str
    recovery_url: str = DEFAULT_RECOVERY_URL


def _store(db: Session, tenant_id: int, provider: str, cfg, encode) -> dict:
    if not db.get(m.Tenant, tenant_id):
        raise HTTPException(404, "tenant not found")
    try:
        cfg.validate()
        enc = encode(cfg)
    except ProviderError as e:
        raise HTTPException(422, str(e)) from None  # reason code only, never the value
    except crypto.CryptoError:
        raise HTTPException(503, "encryption not configured") from None
    rows = db.scalars(select(m.IdentityIntegration).where(
        m.IdentityIntegration.tenant_id == tenant_id)).all()
    other = [r for r in rows if r.provider != provider]
    if other:
        raise HTTPException(409, f"tenant already has a {other[0].provider} integration; "
                                 "delete it first")
    row = rows[0] if rows else None
    event = "integration.updated"
    if row:
        row.config_enc = enc
    else:
        event = "integration.registered"
        row = m.IdentityIntegration(tenant_id=tenant_id, provider=provider, config_enc=enc)
        db.add(row)
        db.flush()
    audit(db, tenant_id, "admin", event, "identity_integration", row.id, f"provider={provider}")
    db.commit()
    return {"provider": provider, "configured": True}


@router.put("/m365")
def put_m365(tenant_id: int, body: M365In, db: Session = Depends(get_db)):
    cfg = M365Config(body.directory_id, body.client_id, body.client_secret, body.sspr_url)
    out = _store(db, tenant_id, "m365", cfg, encode_m365_config)
    return out | {"directory_id": cfg.directory_id, "client_id": cfg.client_id,
                  "sspr_url": cfg.sspr_url}  # never the client secret


@router.put("/google")
def put_google(tenant_id: int, body: GoogleIn, db: Session = Depends(get_db)):
    cfg = GoogleConfig(body.client_email, body.private_key, body.admin_email, body.recovery_url)
    out = _store(db, tenant_id, "google", cfg, encode_google_config)
    return out | {"client_email": cfg.client_email, "admin_email": cfg.admin_email,
                  "recovery_url": cfg.recovery_url}  # never the private key


@router.get("")
def list_integrations(tenant_id: int, db: Session = Depends(get_db)):
    rows = db.scalars(select(m.IdentityIntegration).where(
        m.IdentityIntegration.tenant_id == tenant_id)).all()
    return [{"provider": r.provider, "configured": True} for r in rows]


@router.delete("/{provider}")
def delete_integration(tenant_id: int, provider: str, db: Session = Depends(get_db)):
    row = db.scalar(select(m.IdentityIntegration).where(
        m.IdentityIntegration.tenant_id == tenant_id, m.IdentityIntegration.provider == provider))
    if not row:
        raise HTTPException(404, "integration not found")
    audit(db, tenant_id, "admin", "integration.deleted", "identity_integration", row.id,
          f"provider={provider}")
    db.delete(row)
    db.commit()
    return {"deleted": True}
