"""Cloud Watchdog, tenant side. Tenant admin + module switched on (by us, admin token) for everything.
Every query filters by the caller's tenant. We never write to a customer account: the only AWS calls
are assuming the customer's read-only role and reading through it."""
import os
import re
import secrets
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.auth import current_user
from app.cloud import schedule as sch
from app.cloud.scheduler import apply_defaults
from app.deps import get_aws_connector, get_db, get_queue, require_admin_token
from app.queue import InlineQueue, run_watchdog_scan
from app.security_core import adapters
from app.security_core.plans import module_enabled
from app.services import audit
from app.watchdog.aws import AwsConnector
from app.watchdog.catalogue import card
from app.watchdog.roles import parse_role_arn
from app.watchdog.scanner import REGION_RE
from app.watchdog.service import ScanRefused, check_connection, connected_providers, precheck

router = APIRouter(prefix="/security/aws")
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/watchdog",
                         dependencies=[Depends(require_admin_token)])
MIN_RECHECK = timedelta(seconds=30)
DEFAULT_ROLE_NAME = "EsySecureWatch-ReadOnly"
ROLE_NAME_RE = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")


def role_name() -> str:
    """The name of the role the customer's stack creates (the role ARN is derived from it)."""
    v = os.environ.get("WATCHDOG_ROLE_NAME", "").strip()
    return v if ROLE_NAME_RE.match(v) else DEFAULT_ROLE_NAME


def launch_url(trust: str | None, external_id: str) -> str | None:
    """The AWS console link that opens "create stack" with the template and both values filled in. Only when the operator
    published the template (WATCHDOG_TEMPLATE_URL, an https S3 URL) and this deployment has an AWS identity. It carries the
    company's ExternalId, so it is only ever returned to that company's own administrator and never logged."""
    tpl = os.environ.get("WATCHDOG_TEMPLATE_URL", "").strip()
    if not tpl or not trust or not tpl.startswith("https://"):
        return None
    return ("https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/quickcreate"
            f"?templateURL={quote(tpl, safe='')}&stackName={quote(role_name(), safe='')}"
            f"&param_TrustedAccountId={quote(trust, safe='')}&param_ExternalId={quote(external_id, safe='')}"
            f"&param_RoleName={quote(role_name(), safe='')}")


def watchdog_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "cloud"):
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
        return {"connected": False, "trust_account_id": trust, "available": bool(trust), "role_name": role_name()}
    external_id = crypto.decrypt(c.external_id_enc)
    return {"connected": c.status == "connected", "status": c.status, "account_id": c.account_id,
            "role_arn": c.role_arn, "regions": [r for r in c.regions.split(",") if r], "external_id": external_id,
            "available": bool(trust), "role_name": role_name(), "launch_url": launch_url(trust, external_id),
            "reasons": [r for r in (c.reason or "").split(",") if r],
            "last_checked_at": c.last_checked_at.isoformat() if c.last_checked_at else None,
            "trust_account_id": trust}


def _mine(db: Session, user: m.User) -> m.AwsConnection | None:
    return db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == user.tenant_id))


class ConnectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: str
    role_arn: str | None = None          # optional: normally derived from the account id and the fixed role name
    regions: list[str] | None = None


def tenant_external_id(db: Session, user: m.User) -> str:
    """The company's ExternalId (encrypted), created once and kept. A company that connected before this existed keeps
    the id of its current connection, so the trust it already set up in AWS stays valid."""
    t = db.get(m.Tenant, user.tenant_id)
    if t.aws_external_id_enc:
        return t.aws_external_id_enc
    old = _mine(db, user)
    if old is not None:
        t.aws_external_id_enc = old.external_id_enc
    else:
        t.aws_external_id_enc = crypto.encrypt(secrets.token_urlsafe(32))
        audit(db, user.tenant_id, user.email, "aws.external_id_created", "tenant", user.tenant_id)
    return t.aws_external_id_enc


@router.get("")
def get_connection(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    return _out(_mine(db, user))


@router.put("")
def put_connection(body: ConnectIn, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    c = _mine(db, user)
    if body.role_arn is None and c is not None and c.account_id == body.account_id:
        arn = c.role_arn                                   # saving regions again must not replace a role ARN that was given by hand
    else:
        arn = parse_role_arn(body.role_arn or f"arn:aws:iam::{body.account_id}:role/{role_name()}", body.account_id)
    if arn is None:
        raise HTTPException(422, "enter a 12-digit account id (and, if you give one, the ARN of an IAM role in that account)")
    regions = body.regions
    if regions is not None and (len(regions) > 6 or not all(REGION_RE.match(r) for r in regions)):
        raise HTTPException(422, "up to 6 AWS regions such as ap-south-1")
    csv = ",".join(dict.fromkeys(regions)) if regions is not None else None
    external_id_enc = tenant_external_id(db, user)       # also fills the company-level id from an older connection
    if c is None:
        c = m.AwsConnection(tenant_id=user.tenant_id, account_id=body.account_id, role_arn=arn, regions=csv or "",
                            external_id_enc=external_id_enc)
        db.add(c)
        db.flush()
        audit(db, user.tenant_id, user.email, "aws.connection_added", "aws_connection", c.id, body.account_id)
    elif (c.account_id, c.role_arn) != (body.account_id, arn):
        c.account_id, c.role_arn, c.status, c.reason, c.last_checked_at = body.account_id, arn, "pending", None, None
        audit(db, user.tenant_id, user.email, "aws.connection_changed", "aws_connection", c.id, body.account_id)
    if csv is not None and csv != c.regions:
        c.regions = csv
        audit(db, user.tenant_id, user.email, "aws.regions_changed", "aws_connection", c.id, csv)
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return _out(c)


@router.post("/verify")
def verify(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db),
           aws: AwsConnector | None = Depends(get_aws_connector), queue=Depends(get_queue)):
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
    first_time = c.status != "connected"
    db.commit()                                       # the throttle counts even if the check fails
    result = check_connection(db, c, aws, user.email) is not None
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    if result and first_time:
        _first_connection(db, user, queue)
    return _out(c) | {"ok": result}


def _first_connection(db: Session, user: m.User, queue) -> None:
    """The first time the role checks out: standard schedules and a first scan. Best effort: it never fails the check."""
    try:
        if not apply_defaults(db, user.tenant_id, user.email):
            return
        db.commit()
    except sch.ScheduleError:
        db.rollback()
        return
    if isinstance(queue, InlineQueue):                 # no worker here (local development): do not run a scan inside the request
        return
    try:
        precheck(db, user.tenant_id)
        audit(db, user.tenant_id, user.email, "watchdog.scan_requested", "aws_connection")
        db.commit()
        queue.enqueue(run_watchdog_scan, user.tenant_id)
    except Exception:  # noqa: BLE001 - a missing worker or a refused first scan is not an error for the customer
        db.rollback()


@router.delete("")
def disconnect(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    c = _mine(db, user)
    if c is None:
        raise HTTPException(404, "no AWS connection")
    audit(db, user.tenant_id, user.email, "aws.connection_removed", "aws_connection", c.id, c.account_id)
    db.delete(c)
    db.flush()
    adapters.sync_assets(db, user.tenant_id)
    db.commit()
    return {"deleted": True}


# ---------------------------------------------------------------- scans and findings
REFUSALS = {"no_connection": (404, "no AWS connection"), "too_soon": (429, "a scan ran recently; try again later"),
            "already_running": (409, "a scan is already running"), "role_not_ok": (409, "the role is not acceptable")}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


@router.post("/scan", status_code=202)
def start_scan(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db),
               aws: AwsConnector | None = Depends(get_aws_connector), queue=Depends(get_queue)):
    """Queues a scan of every connected cloud (it can take minutes). Poll GET /security/aws/scans for the outcome."""
    if aws is None and connected_providers(db, user.tenant_id) == ["aws"]:
        raise HTTPException(503, "not available")           # an AWS-only company, and this deployment has no AWS identity
    try:
        precheck(db, user.tenant_id)
    except ScanRefused as e:
        raise HTTPException(*REFUSALS[e.reason]) from None
    audit(db, user.tenant_id, user.email, "watchdog.scan_requested", "aws_connection")
    db.commit()
    queue.enqueue(run_watchdog_scan, user.tenant_id)
    return {"queued": True}


@router.get("/scans")
def list_scans(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id == user.tenant_id)
                      .order_by(m.WatchdogScan.id.desc()).limit(10)).all()
    return [{"id": s.id, "status": s.status, "reason": s.reason, "findings_new": s.findings_new,
             "findings_open": s.findings_open, "started_at": s.started_at.isoformat(),
             "finished_at": s.finished_at.isoformat() if s.finished_at else None} for s in rows]


def _finding_out(f: m.WatchdogFinding) -> dict:
    c = card(f.check_id, f.provider)
    return {"id": f.id, "category": f.category, "check_id": f.check_id, "title": c["title"], "why": c["why"],
            "fix": c["fix"], "resource": f.resource, "region": f.region, "severity": f.severity, "status": f.status,
            "est_monthly_saving_cents": f.est_monthly_saving_cents, "currency": f.currency,
            "provider": f.provider, "account_ref": f.account_ref,
            "first_seen_at": f.first_seen_at.isoformat(), "last_seen_at": f.last_seen_at.isoformat()}


@router.get("/findings")
def list_findings(response: Response, category: str | None = None, severity: str | None = None,
                  status: str = "open", limit: int = 50, offset: int = 0, provider: str | None = None,
                  user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    if category not in (None, "security", "cost") or severity not in (None, "high", "medium", "low") \
            or status not in ("open", "new", "acknowledged", "resolved") or provider not in (None, "aws", "azure", "gcp"):
        raise HTTPException(422, "unknown filter")
    if not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid paging")
    # only clouds that are still connected: after a disconnect its old findings are no longer shown
    where = [m.WatchdogFinding.tenant_id == user.tenant_id, m.WatchdogFinding.provider.in_(connected_providers(db, user.tenant_id))]
    if category:
        where.append(m.WatchdogFinding.category == category)
    if severity:
        where.append(m.WatchdogFinding.severity == severity)
    if provider:
        where.append(m.WatchdogFinding.provider == provider)
    where.append(m.WatchdogFinding.status.in_(["new", "acknowledged"]) if status == "open"
                 else m.WatchdogFinding.status == status)
    total = db.scalar(select(func.count()).select_from(m.WatchdogFinding).where(*where)) or 0
    rank = case((m.WatchdogFinding.severity == "high", 0), (m.WatchdogFinding.severity == "medium", 1), else_=2)
    rows = db.scalars(select(m.WatchdogFinding).where(*where).order_by(rank, m.WatchdogFinding.id.desc())
                      .limit(limit).offset(offset)).all()
    response.headers["X-Total-Count"] = str(total)
    return [_finding_out(f) for f in rows]


def _savings_by_currency(open_: list[m.WatchdogFinding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in open_:
        if f.category == "cost" and f.est_monthly_saving_cents:
            out[f.currency] = out.get(f.currency, 0) + f.est_monthly_saving_cents
    return out


@router.get("/summary")
def summary(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    """Counts of open findings and an advisory score. Not a certification or a compliance result."""
    open_ = db.scalars(select(m.WatchdogFinding).where(
        m.WatchdogFinding.tenant_id == user.tenant_id, m.WatchdogFinding.provider.in_(connected_providers(db, user.tenant_id)),
        m.WatchdogFinding.status.in_(["new", "acknowledged"]))).all()
    sec = [f for f in open_ if f.category == "security"]
    n = {s: sum(1 for f in sec if f.severity == s) for s in ("high", "medium", "low")}
    return {"open_security": n, "open_cost": sum(1 for f in open_ if f.category == "cost"),
            # US dollars only: savings in another currency are never added to them (see savings_by_currency)
            "est_monthly_saving_cents": sum(f.est_monthly_saving_cents or 0 for f in open_ if f.category == "cost" and f.currency == "USD"),
            "savings_by_currency": _savings_by_currency(open_),
            "open_by_provider": {p: sum(1 for f in open_ if f.provider == p) for p in sorted({f.provider for f in open_})},
            "advisory_score": max(0, 100 - 15 * n["high"] - 5 * n["medium"] - n["low"]),
            "note": "Advisory risk score from automated checks. Not a certification or guarantee."}


@router.post("/findings/{finding_id}/acknowledge")
def acknowledge(finding_id: int, user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    f = db.scalar(select(m.WatchdogFinding).where(m.WatchdogFinding.id == finding_id,
                                                  m.WatchdogFinding.tenant_id == user.tenant_id))
    if not f:
        raise HTTPException(404, "finding not found")
    if f.status == "new":
        f.status = "acknowledged"
        audit(db, user.tenant_id, user.email, "watchdog.finding_acknowledged", "watchdog_finding", f.id, f.check_id)
        db.flush()
        adapters.sync_watchdog(db, user.tenant_id, reopen=False)
        db.commit()
    return _finding_out(f)
