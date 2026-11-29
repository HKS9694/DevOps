"""Shared FastAPI dependencies (kept out of main.py so routers can import them)."""
import os
import secrets

from fastapi import Header, HTTPException

from app.db import SessionLocal
from app.integrations import IdentityProvider, ProviderError, ProviderFactory


def _no_provider(db, tenant_id: int) -> IdentityProvider:
    """Default factory. There is deliberately no fake fallback: a tenant without a configured
    integration must fail (and escalate), never report a change that did not happen."""
    raise ProviderError("no_integration")


def get_provider_factory() -> ProviderFactory:
    return _no_provider


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _check_token(supplied: str, env_name: str, label: str) -> None:
    expected = os.environ.get(env_name, "")
    if not expected:
        raise HTTPException(503, f"{label} not configured")
    if not secrets.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, f"invalid {label} token")


def require_admin_token(x_admin_token: str = Header(default="")):
    _check_token(x_admin_token, "ADMIN_TOKEN", "admin API")


def require_bot_token(x_bot_token: str = Header(default="")):
    _check_token(x_bot_token, "BOT_SERVICE_TOKEN", "bot API")
