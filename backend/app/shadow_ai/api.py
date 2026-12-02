"""Shadow AI Guard endpoints. Two audiences with two different credentials, never mixed:
- the browser extension: `X-Extension-Token` (tenant enrolment token), only /extension/*
- the company administrator: the normal dashboard login, /security/shadow-ai/* (plan must include the module)."""
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.deps import get_db
from app.security_core.plans import module_enabled
from app.shadow_ai import findings
from app.shadow_ai import service as S
from app.tenant_status import REFUSAL, is_active

ext_router = APIRouter(prefix="/extension")
router = APIRouter(prefix="/security/shadow-ai")

ERRORS = {"invalid": 422, "notice_required": 422, "too_many_tokens": 409, "not_found": 404, "rate_limited": 429}


def _raise(e: S.ShadowError):
    raise HTTPException(ERRORS[e.kind], e.detail or e.kind.replace("_", " ")) from None


# ---------------------------------------------------------------- the extension
def current_token(x_extension_token: str = Header(default=""), db: Session = Depends(get_db)) -> m.ExtensionToken:
    row = S.token_by_secret(db, x_extension_token)
    if row is None:
        raise HTTPException(401, "invalid extension token")
    if not is_active(db.get(m.Tenant, row.tenant_id)):
        raise HTTPException(403, REFUSAL)
    return row


@ext_router.get("/policy")
def extension_policy(token: m.ExtensionToken = Depends(current_token), db: Session = Depends(get_db)):
    S.touch(db, token)
    body = S.extension_view(S.policy_for(db, token.tenant_id))
    db.commit()
    return body


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")        # a field we do not know (such as "text") is refused, never stored
    site: str = Field(max_length=24)
    rule: str = Field(max_length=16)
    action: str = Field(max_length=12)
    count: int = Field(default=1, ge=1, le=100)


class EventsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_email: str | None = Field(default=None, max_length=320)
    events: list[EventIn] = Field(min_length=1, max_length=100)


@ext_router.post("/events")
def extension_events(body: EventsIn, token: m.ExtensionToken = Depends(current_token), db: Session = Depends(get_db)):
    try:
        stored = S.ingest(db, token, body.user_email, [e.model_dump() for e in body.events])
    except S.ShadowError as e:
        _raise(e)
    S.touch(db, token)
    db.commit()
    return {"accepted": stored}


# ---------------------------------------------------------------- the administrator
def shadow_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "shadow_ai"):
        raise HTTPException(403, "the Shadow AI Guard is not included in this company's plan")
    return user


class PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    confirm_notice: bool = False
    sites_disabled: list[str] = Field(default_factory=list, max_length=20)
    default_action: str = "warn"
    rule_actions: dict[str, str] = Field(default_factory=dict)
    keywords: list[str] = Field(default_factory=list, max_length=100)
    bulk_email_threshold: int = 5


@router.get("/policy")
def get_policy(user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    p = S.policy_for(db, user.tenant_id)
    db.commit()
    return S.admin_view(p)


@router.put("/policy")
def put_policy(body: PolicyIn, user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    try:
        p = S.update_policy(db, user.tenant_id, user.email, enabled=body.enabled, confirm_notice=body.confirm_notice,
                            sites_disabled=body.sites_disabled, default_action=body.default_action, rule_actions_in=body.rule_actions,
                            keywords=body.keywords, bulk_email_threshold=body.bulk_email_threshold)
    except S.ShadowError as e:
        db.rollback()
        _raise(e)
    db.commit()
    return S.admin_view(p)


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str


def _token_out(t: m.ExtensionToken) -> dict:
    return {"id": t.id, "label": t.label, "created_by": t.created_by, "created_at": t.created_at.isoformat(),
            "last_seen_at": t.last_seen_at.isoformat() if t.last_seen_at else None, "revoked": t.revoked_at is not None}


@router.post("/tokens", status_code=201)
def create_token(body: TokenIn, user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    """The token is shown ONCE, here. We keep only its hash."""
    try:
        row, plain = S.create_token(db, user.tenant_id, body.label, user.email)
    except S.ShadowError as e:
        db.rollback()
        _raise(e)
    db.commit()
    return {**_token_out(row), "token": plain}


@router.get("/tokens")
def list_tokens(user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    from sqlalchemy import select
    rows = db.scalars(select(m.ExtensionToken).where(m.ExtensionToken.tenant_id == user.tenant_id).order_by(m.ExtensionToken.id.desc())).all()
    return [_token_out(t) for t in rows]


@router.delete("/tokens/{token_id}")
def revoke_token(token_id: int, user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    try:
        row = S.revoke_token(db, user.tenant_id, token_id, user.email)
    except S.ShadowError as e:
        _raise(e)
    db.commit()
    return _token_out(row)


@router.get("/usage")
def usage(days: int = 30, user: m.User = Depends(shadow_admin), db: Session = Depends(get_db)):
    if not 1 <= days <= 90:
        raise HTTPException(422, "days must be between 1 and 90")
    return findings.usage(db, user.tenant_id, days)
