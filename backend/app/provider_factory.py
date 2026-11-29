"""Builds the identity provider for a tenant from its stored (encrypted) integration."""
import json

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.google import DEFAULT_RECOVERY_URL, GoogleConfig, GoogleProvider
from app.integrations import IdentityProvider, ProviderError
from app.m365 import DEFAULT_SSPR_URL, M365Config, M365Provider


def HTTP_CLIENT_FACTORY() -> httpx.Client:  # noqa: N802 - tests replace this with a fake Graph
    return httpx.Client(timeout=10.0)


def encode_m365_config(cfg: M365Config) -> str:
    return crypto.encrypt(json.dumps({
        "directory_id": cfg.directory_id, "client_id": cfg.client_id,
        "client_secret": cfg.client_secret, "sspr_url": cfg.sspr_url}))


def encode_google_config(cfg: GoogleConfig) -> str:
    return crypto.encrypt(json.dumps({
        "client_email": cfg.client_email, "private_key": cfg.private_key,
        "admin_email": cfg.admin_email, "recovery_url": cfg.recovery_url}))


def provider_for_tenant(db: Session, tenant_id: int) -> IdentityProvider:
    """Raises ProviderError (safe reason code) if the tenant has no single usable integration."""
    rows = db.scalars(select(m.IdentityIntegration).where(
        m.IdentityIntegration.tenant_id == tenant_id)).all()
    if not rows:
        raise ProviderError("no_integration")
    if len(rows) > 1:  # one identity provider per tenant; anything else is ambiguous
        raise ProviderError("integration_conflict")
    row = rows[0]
    try:
        data = json.loads(crypto.decrypt(row.config_enc))
        if row.provider == "m365":
            return M365Provider(
                M365Config(data["directory_id"], data["client_id"], data["client_secret"],
                           data.get("sspr_url", DEFAULT_SSPR_URL)),
                client=HTTP_CLIENT_FACTORY())
        if row.provider == "google":
            return GoogleProvider(
                GoogleConfig(data["client_email"], data["private_key"], data["admin_email"],
                             data.get("recovery_url", DEFAULT_RECOVERY_URL)),
                client=HTTP_CLIENT_FACTORY())
    except (crypto.CryptoError, ValueError, KeyError, TypeError):
        raise ProviderError("integration_unreadable") from None
    raise ProviderError("unsupported_provider")
