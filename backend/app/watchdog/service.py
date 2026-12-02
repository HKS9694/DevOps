"""Cloud Watchdog scan service: verify the role, run the scan, reconcile findings, audit. No auto-fix
anywhere: this module only reads from the customer's account."""
import os
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.cloud.provider import AwsProvider, CloudProvider, ProviderError
from app.security_core import adapters
from app.security_core import notify as security_notify
from app.security_core.plans import enabled_clause
from app.services import audit, notify
from app.watchdog.aws import AwsConnector, AwsError, AwsSession
from app.watchdog.catalogue import card
from app.watchdog.roles import check_read_only
from app.watchdog.scanner import REGION_RE, RawFinding, ScanRunner

RUNNING_STALE = timedelta(hours=1)


class ScanRefused(Exception):
    """reason: no_connection | too_soon | already_running | role_not_ok"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def min_interval() -> timedelta:
    try:
        return timedelta(hours=max(0.0, float(os.environ.get("WATCHDOG_MIN_SCAN_HOURS", "6"))))
    except ValueError:
        return timedelta(hours=6)


def default_regions() -> list[str]:
    raw = os.environ.get("WATCHDOG_DEFAULT_REGIONS", "ap-south-1,us-east-1")
    return [r for r in (x.strip() for x in raw.split(",")) if REGION_RE.match(r)] or ["us-east-1"]


def regions_for(c: m.AwsConnection) -> list[str]:
    return [r for r in c.regions.split(",") if REGION_RE.match(r)] or default_regions()


def check_connection(db: Session, c: m.AwsConnection, aws: AwsConnector, actor: str) -> AwsSession | None:
    """Assume the role and check it is still read-only; updates and audits the status. Returns the
    session only when the role is acceptable. Runs before every scan, not just at connect time."""
    try:
        session = aws.assume(c.account_id, c.role_arn, crypto.decrypt(c.external_id_enc))
    except AwsError as e:
        c.status, c.reason = "error", e.reason
        audit(db, c.tenant_id, actor, "aws.verify_failed", "aws_connection", c.id, e.reason)
        return None
    res = check_read_only(session)
    if res.error:
        c.status, c.reason = "error", res.error
    elif not res.ok:
        c.status, c.reason = "rejected", ",".join(res.violations[:20])
    else:
        c.status, c.reason = "connected", None
    ok = c.status == "connected"
    audit(db, c.tenant_id, actor, "aws.verified" if ok else "aws.verify_failed", "aws_connection", c.id,
          "connected" if ok else f"{c.status}: {c.reason}"[:300])
    return session if ok else None


def _aware(d):
    return d if d.tzinfo else d.replace(tzinfo=m.now().tzinfo)


def _kinds_of(kinds) -> tuple[str, ...]:
    chosen = tuple(k for k in ("security", "cost") if k in set(kinds))
    if not chosen:
        raise ValueError("kinds must include security and/or cost")
    return chosen


def _busy(db: Session, tenant_id: int, kinds: tuple[str, ...], enforce_interval: bool, now=None) -> None:
    """Raises ScanRefused when a scan is running, or when one of the same kind finished too recently.
    Only one scan runs per company at a time; a security scan does not make a cost scan 'too soon'."""
    now = now or m.now()
    for prev in db.scalars(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id == tenant_id)
                           .order_by(m.WatchdogScan.id.desc()).limit(5)):
        if prev.status == "running" and now - _aware(prev.started_at) < RUNNING_STALE:
            raise ScanRefused("already_running")
        prev_kinds = {"security", "cost"} if prev.kind == "all" else {prev.kind}
        if enforce_interval and prev.status == "done" and prev_kinds & set(kinds) and now - _aware(prev.started_at) < min_interval():
            raise ScanRefused("too_soon")


def run_scan(db: Session, tenant_id: int, aws: AwsConnector | None, runner: ScanRunner | None, actor: str = "system",
             enforce_interval: bool = True, kinds=("security", "cost"),
             provider: CloudProvider | None = None) -> tuple[m.WatchdogScan, list[m.WatchdogFinding]]:
    """Returns the scan and the findings that are new in it. Raises ScanRefused before doing anything.
    `kinds` limits the scan to security checks, cost checks or both; findings of a check that did not run
    are never marked resolved. `provider` replaces the AWS one built from `aws` and `runner` (tests)."""
    kinds = _kinds_of(kinds)
    prov = provider or AwsProvider(aws, runner)  # type: ignore[arg-type]
    c = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    if c is None:
        raise ScanRefused("no_connection")
    now = m.now()
    _busy(db, tenant_id, kinds, enforce_interval)
    session = prov.verify(db, c, actor)
    db.flush()
    adapters.sync_assets(db, tenant_id)
    if session is None:
        db.commit()
        raise ScanRefused("role_not_ok")
    scan = m.WatchdogScan(tenant_id=tenant_id, started_at=now, provider=prov.name if provider else "aws",
                          kind="all" if len(kinds) == 2 else kinds[0])
    db.add(scan)
    db.flush()
    audit(db, tenant_id, actor, "watchdog.scan_started", "watchdog_scan", scan.id)
    db.commit()
    errors: list[str] = []
    raw: list[RawFinding] = []
    regions = prov.regions(c)
    if "security" in kinds:
        try:
            raw = prov.scan_security(session, c, regions)
        except ProviderError as e:
            errors.append(f"security:{e.reason}")
    cost_ran: set[str] = set()
    if "cost" in kinds:
        try:
            cost_raw, cost_ran = prov.scan_cost(session, c, regions)
            raw = raw + cost_raw
        except ProviderError as e:
            errors.append(f"cost:{e.reason}")
    if len(errors) == len(kinds):
        scan.status, scan.reason, scan.finished_at = "failed", ",".join(errors)[:80], m.now()
        audit(db, tenant_id, actor, "watchdog.scan_failed", "watchdog_scan", scan.id, scan.reason)
        adapters.record_scan(db, tenant_id, "cloud", "failed", scan.started_at, scan.reason)
        db.commit()
        return scan, []
    ran = ({r.check_id for r in raw if r.category == "security"} if "security" in kinds and not any(e.startswith("security:") for e in errors) else set()) | cost_ran
    new = reconcile(db, tenant_id, raw, m.now(), ran)
    scan.status, scan.finished_at, scan.findings_new = "done", m.now(), len(new)
    scan.reason = ",".join(errors)[:80] or None                  # set on a done scan = partial result
    scan.findings_open = len(db.scalars(select(m.WatchdogFinding.id).where(
        m.WatchdogFinding.tenant_id == tenant_id, m.WatchdogFinding.status != "resolved")).all())
    for f in new:
        audit(db, tenant_id, actor, "watchdog.finding_recorded", "watchdog_finding", f.id, f"{f.check_id} {f.severity}")
    alert_new_findings(db, tenant_id, new)
    shared_new = adapters.sync_watchdog(db, tenant_id)               # shared findings layer
    security_notify.queue_instant(db, tenant_id, shared_new)
    adapters.record_scan(db, tenant_id, "cloud", "done", scan.started_at, scan.reason, len(shared_new))
    if errors:
        audit(db, tenant_id, actor, "watchdog.scan_partial", "watchdog_scan", scan.id, scan.reason)
    audit(db, tenant_id, actor, "watchdog.scan_finished", "watchdog_scan", scan.id,
          f"new={len(new)} open={scan.findings_open}")
    db.commit()
    return scan, new


def precheck(db: Session, tenant_id: int, enforce_interval: bool = True, kinds=("security", "cost"), now=None) -> None:
    """The refusals run_scan would make, without doing anything (so an endpoint can answer at once)."""
    if db.scalar(select(m.AwsConnection.id).where(m.AwsConnection.tenant_id == tenant_id)) is None:
        raise ScanRefused("no_connection")
    _busy(db, tenant_id, _kinds_of(kinds), enforce_interval, now)


def alert_new_findings(db: Session, tenant_id: int, new: list[m.WatchdogFinding]) -> m.Ticket | None:
    """One alert ticket per scan for new high-severity security findings: the company admins are
    notified and a human decides. Nothing is changed in the customer's account, ever."""
    high = [f for f in new if f.category == "security" and f.severity == "high"]
    admins = db.scalars(select(m.User).where(m.User.tenant_id == tenant_id, m.User.is_admin.is_(True))
                        .order_by(m.User.id)).all()
    if not high or not admins:
        return None
    titles: dict[str, int] = {}
    for f in high:
        t = card(f.check_id)["title"]
        titles[t] = titles.get(t, 0) + 1
    listing = "; ".join(f"{t} ({n})" if n > 1 else t for t, n in list(titles.items())[:5])
    if len(titles) > 5:
        listing += f"; and {len(titles) - 5} more kinds"
    text = (f"Security alert: Cloud Watchdog found {len(high)} new high-severity issue{'s' if len(high) != 1 else ''} "
            f"in your AWS account: {listing}. Review them on the Cloud Watchdog page; fix steps are shown for each. "
            "Nothing was changed automatically.")
    ticket = m.Ticket(tenant_id=tenant_id, requester_id=admins[0].id, text=text, category="security_alert",
                      status="escalated", classifier="rules")
    db.add(ticket)
    db.flush()
    audit(db, tenant_id, "system", "ticket.created", "ticket", ticket.id, "security_alert")
    for f in high:
        f.alerted_at = m.now()
    summary = f"{len(high)} new high-severity AWS issue(s): {listing}"[:500]
    for a in admins:
        notify(db, tenant_id, a.id, ticket.id, "watchdog_alert", detail=summary)
    return ticket


def reconcile(db: Session, tenant_id: int, raw: list[RawFinding], now, ran: set[str] | None = None) -> list[m.WatchdogFinding]:
    """Failing results become findings (new, or reopened); a finding whose check ran and now passes
    is marked resolved. Findings of checks that did not report are left alone, so a scanner that
    silently skipped a check cannot make problems look fixed."""
    existing = {(f.check_id, f.resource, f.region): f for f in db.scalars(select(m.WatchdogFinding).where(
        m.WatchdogFinding.tenant_id == tenant_id))}
    seen_fail: set[tuple[str, str, str]] = set()
    ran = set(ran) if ran is not None else {r.check_id for r in raw}
    new: list[m.WatchdogFinding] = []
    for r in raw:
        key = (r.check_id, r.resource, r.region)
        if not r.failed:
            continue
        seen_fail.add(key)
        f = existing.get(key)
        if f is None:
            f = m.WatchdogFinding(tenant_id=tenant_id, category=r.category, check_id=r.check_id, resource=r.resource,
                                  region=r.region, severity=r.severity, first_seen_at=now, last_seen_at=now,
                                  est_monthly_saving_cents=r.saving_cents)
            db.add(f)
            existing[key] = f
            new.append(f)
        else:
            f.severity, f.last_seen_at, f.est_monthly_saving_cents = r.severity, now, r.saving_cents
            if f.status == "resolved":
                f.status, f.alerted_at = "new", None
                new.append(f)
    for key, f in existing.items():
        if key not in seen_fail and f.check_id in ran and f.status != "resolved":
            f.status = "resolved"
    db.flush()
    return new


def scan_all(db: Session, aws: AwsConnector, runner: ScanRunner) -> dict:
    """The scheduled job: every tenant with the module on and a connection. One tenant's failure
    never stops the others."""
    out = {"tenants": 0, "scanned": 0, "skipped": 0, "failed": 0, "new_findings": 0}
    tids = db.scalars(select(m.Tenant.id).join(m.AwsConnection, m.AwsConnection.tenant_id == m.Tenant.id)
                      .where(enabled_clause("cloud")).order_by(m.Tenant.id)).all()
    for tid in tids:
        out["tenants"] += 1
        try:
            scan, new = run_scan(db, tid, aws, runner)
        except ScanRefused:
            out["skipped"] += 1
            continue
        except Exception:  # noqa: BLE001 - isolate tenants; the failure is visible as a missing scan
            db.rollback()
            out["failed"] += 1
            continue
        out["scanned" if scan.status == "done" else "failed"] += 1
        out["new_findings"] += len(new)
    return out
