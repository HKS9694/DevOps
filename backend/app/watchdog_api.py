"""Cloud Watchdog, tenant side. Tenant admin + module switched on (by us, admin token) for everything.
Every query filters by the caller's tenant. We never write to a customer account: the only AWS calls
are assuming the customer's read-only role and reading through it."""
import os
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.auth import current_user
from app.deps import get_aws_connector, get_db, require_admin_token
from app.services import audit
from app.watchdog.aws import AwsConnector
from app.watchdog.roles import check_read_only, parse_role_arn

router = APIRouter(prefix="/security/aws")
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/watchdog",
                         dependencies=[Depends(require_admin_token)])
MIN_RECHECK = timedelta(seconds=30)


def watchdog_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not db.get(m.Tenant, user.tenant_id).watchdog_enabled:
        raise HTTPException(403, "Cloud Watchdog is not enabled for this company")
    return user


class EnabledIn(BaseModel):
    enabled: bool


@admin_router.put("")
def set_enabled(tenant_id: int, body: EnabledIn, db: Session = Depends(get_db)):
    t = db.get(m.Tenant, tenant_id)
    if not t:
        raise HTTPException(404, "tenant not found")
    if t.watchdog_enabled != body.enabled:
        t.watchdog_enabled = body.enabled
        audit(db, tenant_id, "admin", "tenant.watchdog_enabled" if body.enabled
              else "tenant.watchdog_disabled", "tenant", tenant_id)
        db.commit()
    return {"tenant_id": tenant_id, "watchdog_enabled": t.watchdog_enabled}


def _out(c: m.AwsConnection | None) -> dict:
    trust = os.environ.get("WATCHDOG_AWS_ACCOUNT_ID", "") or None
    if c is None:
        return {"connected": False, "trust_account_id": trust}
    return {"connected": c.status == "connected", "status": c.status, "account_id": c.account_id,
            "role_arn": c.role_arn, "external_id": crypto.decrypt(c.external_id_enc),
            "reasons": [r for r in (c.reason or "").split(",") if r],
            "last_checked_at": c.last_checked_at.isoformat() if c.last_checked_at else None,
            "trust_account_id": trust}


def _mine(db: Session, user: m.User) -> m.AwsConnection | None:
    return db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == user.tenant_id))


class ConnectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: str
    role_arn: str


@router.get("")
def get_connection(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    return _out(_mine(db, user))


@router.put("")
def put_connection(body: ConnectIn, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    arn = parse_role_arn(body.role_arn, body.account_id)
    if arn is None:
        raise HTTPException(422, "enter a 12-digit account id and the ARN of an IAM role in that account")
    c = _mine(db, user)
    if c is None:
        c = m.AwsConnection(tenant_id=user.tenant_id, account_id=body.account_id, role_arn=arn,
                            external_id_enc=crypto.encrypt(secrets.token_urlsafe(32)))
        db.add(c)
        db.flush()
        audit(db, user.tenant_id, user.email, "aws.connection_added", "aws_connection", c.id, body.account_id)
    elif (c.account_id, c.role_arn) != (body.account_id, arn):
        c.account_id, c.role_arn, c.status, c.reason, c.last_checked_at = body.account_id, arn, "pending", None, None
        audit(db, user.tenant_id, user.email, "aws.connection_changed", "aws_connection", c.id, body.account_id)
    db.commit()
    return _out(c)


@router.post("/verify")
def verify(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db),
           aws: AwsConnector | None = Depends(get_aws_connector)):
    """Assumes the role and checks it is read-only. Re-run before every scan as well."""
    if aws is None:
        raise HTTPException(503, "not available")
    c = _mine(db, user)
    if c is None:
        raise HTTPException(404, "no AWS connection")
    now = m.now()
    last = c.last_checked_at
    if last and now - (last if last.tzinfo else last.replace(tzinfo=now.tzinfo)) < MIN_RECHECK:
        raise HTTPException(429, "please wait a moment before checking again")
    c.last_checked_at = now
    db.commit()                                       # the throttle counts even if the check fails
    result = verify_connection(db, c, aws, user.email)
    db.commit()
    return _out(c) | {"ok": result}


def verify_connection(db: Session, c: m.AwsConnection, aws: AwsConnector, actor: str) -> bool:
    """Updates and audits the connection status. Used by the endpoint and by every scan."""
    from app.watchdog.aws import AwsError
    try:
        session = aws.assume(c.account_id, c.role_arn, crypto.decrypt(c.external_id_enc))
    except AwsError as e:
        c.status, c.reason = "error", e.reason
        audit(db, c.tenant_id, actor, "aws.verify_failed", "aws_connection", c.id, e.reason)
        return False
    res = check_read_only(session)
    if res.error:
        c.status, c.reason = "error", res.error
    elif not res.ok:
        c.status, c.reason = "rejected", ",".join(res.violations[:20])
    else:
        c.status, c.reason = "connected", None
    audit(db, c.tenant_id, actor, "aws.verified" if c.status == "connected" else "aws.verify_failed",
          "aws_connection", c.id, c.status if c.status == "connected" else f"{c.status}: {c.reason}"[:300])
    return c.status == "connected"


@router.delete("")
def disconnect(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    c = _mine(db, user)
    if c is None:
        raise HTTPException(404, "no AWS connection")
    audit(db, user.tenant_id, user.email, "aws.connection_removed", "aws_connection", c.id, c.account_id)
    db.delete(c)
    db.commit()
    return {"deleted": True}
