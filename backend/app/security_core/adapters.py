"""Connect the existing module tables to the shared findings layer. Every function is idempotent (safe to call
after each scan and from the backfill job) and tenant-scoped. The module tables stay the source of truth for
module detail; the shared layer is what the dashboard, risk score and notifications read.

Return values list the findings that are NEW (or reopened) so the notification step can alert on exactly those.
"""
import json
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import models as m
from app.security_core import findings as F
from app.watchdog.catalogue import card

HIGH_DATA = ("password", "token", "api key", "private key", "session")


# ---------------------------------------------------------------- leaked credentials
def _exposure_text(e: m.Exposure) -> tuple[str, str, str, str | None]:
    classes = json.loads(e.data_classes or "[]")
    shown = ", ".join(classes[:6]) if classes else "no details"
    title = f"{e.email} appears in the {e.breach_name} data breach"
    why = f"Data exposed in that breach: {shown}. Exposed passwords or sign-in tokens can be used to take over an account, especially if reused."
    fix = ("Change this account's password everywhere it was reused and make sure multi-factor sign-in is on. "
           "Your administrator can ask the employee's manager to approve a password reset.")
    wants_reset = e.user_id is not None and any(any(h in c.lower() for h in HIGH_DATA) for c in classes)
    return title, why, fix, "password_reset" if wants_reset else None


def sync_exposures(db: Session, tenant_id: int) -> list[m.SecurityFinding]:
    """Create a finding for every stored exposure that has none, and carry the acknowledged state over.
    A finding someone marked fixed or ignored is never reopened by this (only a NEW exposure creates a new finding)."""
    new: list[m.SecurityFinding] = []
    for e in db.scalars(select(m.Exposure).where(m.Exposure.tenant_id == tenant_id).order_by(m.Exposure.id)):
        key = f"exposure:{e.id}"
        existing = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == "leaks",
                                                             m.SecurityFinding.dedupe_key == key))
        if existing is None:
            title, why, fix, action = _exposure_text(e)
            f, is_new = F.upsert_finding(db, tenant_id, "leaks", key, e.severity, title, why, fix, ("exposures", e.id), action, now=e.first_seen_at, reopen=False)
            if is_new:
                new.append(f)
            existing = f
        if e.status == "acknowledged" and existing.status == "open":
            F.set_status(db, tenant_id, existing.id, "acknowledged", "system")
    return new


# ---------------------------------------------------------------- cloud findings
def sync_watchdog(db: Session, tenant_id: int, reopen: bool = True) -> list[m.SecurityFinding]:
    """Mirror Cloud Watchdog findings. Active ones are (re)reported; resolved ones become fixed; acknowledged carries over.
    Pass reopen=False when not called right after a scan."""
    new: list[m.SecurityFinding] = []
    for w in db.scalars(select(m.WatchdogFinding).where(m.WatchdogFinding.tenant_id == tenant_id).order_by(m.WatchdogFinding.id)):
        key = f"watchdog:{w.id}"
        if w.status == "resolved":
            F.mark_fixed(db, tenant_id, "cloud", key)
            continue
        c = card(w.check_id, w.provider)
        title = f"{c['title']}: {w.resource}"
        f, is_new = F.upsert_finding(db, tenant_id, "cloud", key, w.severity, title, c["why"], c["fix"], ("watchdog_findings", w.id),
                                     None, now=w.last_seen_at, reopen=reopen)
        if is_new:
            new.append(f)
        if w.status == "acknowledged" and f.status == "open":
            F.set_status(db, tenant_id, f.id, "acknowledged", "system")
    return new


# ---------------------------------------------------------------- verified assets
def sync_assets(db: Session, tenant_id: int) -> None:
    """Mirror verified domains and connected AWS accounts; drop assets whose source no longer exists."""
    wanted: dict[tuple[str, str], tuple[str, str, datetime | None, datetime | None]] = {}
    for d in db.scalars(select(m.VerifiedDomain).where(m.VerifiedDomain.tenant_id == tenant_id)):
        if d.status in ("verified", "unverified"):
            wanted[("domain", d.domain)] = ("dns_txt", d.status, d.verified_at, d.last_checked_at)
    for c in db.scalars(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id)):
        wanted[("aws_account", c.account_id)] = ("external_id_role", "verified" if c.status == "connected" else "unverified",
                                                  c.last_checked_at if c.status == "connected" else None, c.last_checked_at)
    for cc in db.scalars(select(m.CloudConnection).where(m.CloudConnection.tenant_id == tenant_id, m.CloudConnection.provider == "azure")):
        for sub in (s for s in cc.account_refs.split(",") if s):
            wanted[("azure_subscription", sub)] = ("app_registration", "verified" if cc.status == "connected" else "unverified",
                                                   cc.last_checked_at if cc.status == "connected" else None, cc.last_checked_at)
    have = {(a.type, a.value): a for a in db.scalars(select(m.VerifiedAsset).where(m.VerifiedAsset.tenant_id == tenant_id))}
    for (typ, value), (method, status, verified_at, checked) in wanted.items():
        a = have.get((typ, value))
        if a is None:
            db.add(m.VerifiedAsset(tenant_id=tenant_id, type=typ, value=value, method=method, status=status, verified_at=verified_at, last_checked_at=checked))
        else:
            a.method, a.status, a.last_checked_at = method, status, checked
            a.verified_at = verified_at or a.verified_at
    for key, a in have.items():
        if key not in wanted:
            db.execute(delete(m.VerifiedAsset).where(m.VerifiedAsset.id == a.id, m.VerifiedAsset.tenant_id == tenant_id))


# ---------------------------------------------------------------- scans
def record_scan(db: Session, tenant_id: int, module: str, status: str, started: datetime, reason: str | None = None,
                new: int = 0) -> m.SecurityScan:
    open_ = len(db.scalars(select(m.SecurityFinding.id).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == module,
                                                              m.SecurityFinding.status.in_(F.ACTIVE))).all())
    row = m.SecurityScan(tenant_id=tenant_id, module=module, status=status, reason=(reason or None) and reason[:80], started_at=started,
                         finished_at=m.now(), findings_new=new, findings_open=open_)
    db.add(row)
    db.flush()
    return row


def backfill(db: Session, tenant_id: int) -> dict:
    """Bring one tenant's shared layer up to date from the module tables (the `security-backfill` job)."""
    sync_assets(db, tenant_id)
    leaks = sync_exposures(db, tenant_id)
    cloud = sync_watchdog(db, tenant_id, reopen=False)
    return {"leaks_new": len(leaks), "cloud_new": len(cloud)}
