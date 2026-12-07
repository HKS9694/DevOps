"""Cloud Watchdog scan service: verify the role, run the scan, reconcile findings, audit. No auto-fix
anywhere: this module only reads from the customer's account."""
import os
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.cloud.provider import PROVIDER_LABEL, CloudProvider, ProviderError, build_registry
from app.integrations import ProviderError as AzureProviderError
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


def _busy(db: Session, tenant_id: int, provider: str, kinds: tuple[str, ...], enforce_interval: bool, now=None) -> None:
    """Raises ScanRefused when a scan is running (one at a time per company, whatever the cloud), or when a scan
    of the same cloud and kind finished too recently. A security scan does not make a cost scan 'too soon'."""
    now = now or m.now()
    for prev in db.scalars(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id == tenant_id)
                           .order_by(m.WatchdogScan.id.desc()).limit(10)):
        if prev.status == "running" and now - _aware(prev.started_at) < RUNNING_STALE:
            raise ScanRefused("already_running")
        prev_kinds = {"security", "cost"} if prev.kind == "all" else {prev.kind}
        if (enforce_interval and prev.status == "done" and prev.provider == provider and prev_kinds & set(kinds)
                and now - _aware(prev.started_at) < min_interval()):
            raise ScanRefused("too_soon")


def connected_providers(db: Session, tenant_id: int) -> list[str]:
    """Names of the clouds this company has a connection row for (connected or not), AWS first."""
    names = ["aws"] if db.scalar(select(m.AwsConnection.id).where(m.AwsConnection.tenant_id == tenant_id)) else []
    names += list(db.scalars(select(m.CloudConnection.provider).where(m.CloudConnection.tenant_id == tenant_id)
                             .order_by(m.CloudConnection.id)))
    return names


def targets(db: Session, tenant_id: int, registry: dict[str, CloudProvider]) -> list[tuple[CloudProvider, object]]:
    """(provider, connection row) for every cloud the company has connected and this deployment can scan."""
    out: list[tuple[CloudProvider, object]] = []
    c = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    if c is not None and "aws" in registry:
        out.append((registry["aws"], c))
    for cc in db.scalars(select(m.CloudConnection).where(m.CloudConnection.tenant_id == tenant_id).order_by(m.CloudConnection.id)):
        if cc.provider in registry:
            out.append((registry[cc.provider], cc))
    return out


def run_scan(db: Session, tenant_id: int, aws: AwsConnector | None, runner: ScanRunner | None, actor: str = "system",
             enforce_interval: bool = True, kinds=("security", "cost"), provider: CloudProvider | None = None,
             providers: dict[str, CloudProvider] | None = None) -> tuple[m.WatchdogScan, list[m.WatchdogFinding]]:
    """Scans every cloud the company has connected, one scan record per cloud. Returns a scan (a failed one only
    if every cloud failed) and the findings that are new in all of them. Raises ScanRefused before doing anything
    when nothing can run. `kinds` limits the scan to security checks, cost checks or both; findings of a check that
    did not run are never marked resolved. `provider` replaces the AWS one (tests); `providers` is the registry."""
    kinds = _kinds_of(kinds)
    registry = {"aws": provider} if provider else (providers if providers is not None else build_registry(aws, runner))
    found = targets(db, tenant_id, registry)
    if not found:
        raise ScanRefused("no_connection")
    refusal: ScanRefused | None = None
    runnable: list[tuple[CloudProvider, object]] = []
    for prov, conn in found:
        try:
            _busy(db, tenant_id, prov.name, kinds, enforce_interval)
        except ScanRefused as e:
            if e.reason == "already_running":
                raise
            refusal = refusal or e
            continue
        runnable.append((prov, conn))
    if not runnable:
        raise refusal or ScanRefused("no_connection")
    scans: list[m.WatchdogScan] = []
    new_all: list[m.WatchdogFinding] = []
    for prov, conn in runnable:
        done = _scan_one(db, tenant_id, prov, conn, kinds, actor)
        if done is None:
            refusal = refusal or ScanRefused("role_not_ok")
            continue
        scans.append(done[0])
        new_all += done[1]
    if not scans:
        raise refusal or ScanRefused("role_not_ok")
    return next((s for s in scans if s.status != "failed"), scans[0]), new_all


def _save_estimate(db: Session, tenant_id: int, prov, session, conn, regions: list[str], refs: list[str], scan_id: int, actor: str) -> bool:
    """The expected monthly cost of what runs now. It never fails the scan: if it cannot be made, the scan still finishes without it."""
    from app.watchdog import estimate_store
    from app.watchdog.estimate import Estimate
    from app.watchdog.prices import load_book
    try:
        got = prov.estimate_cost(session, conn, regions, load_book(db, prov.name))
    except (ProviderError, AwsError, AzureProviderError):
        return False
    for ref, est in ({refs[0] if refs else "": got} if isinstance(got, Estimate) else got).items():     # one per account (Azure: per subscription)
        estimate_store.save(db, tenant_id, prov.name, ref, scan_id, est, actor)
    return True


def _scan_one(db: Session, tenant_id: int, prov: CloudProvider, conn: object, kinds: tuple[str, ...],
              actor: str) -> tuple[m.WatchdogScan, list[m.WatchdogFinding]] | None:
    """One cloud. None when the access is not acceptable (nothing was scanned)."""
    now = m.now()
    session = prov.verify(db, conn, actor)
    db.flush()
    adapters.sync_assets(db, tenant_id)
    if session is None:
        db.commit()
        return None
    refs = prov.account_refs(conn)
    scan = m.WatchdogScan(tenant_id=tenant_id, started_at=now, provider=prov.name,
                          kind="all" if len(kinds) == 2 else kinds[0])
    db.add(scan)
    db.flush()
    audit(db, tenant_id, actor, "watchdog.scan_started", "watchdog_scan", scan.id, prov.name)
    db.commit()
    errors: list[str] = []
    raw: list[RawFinding] = []
    regions = prov.regions(conn)
    if "security" in kinds:
        try:
            raw = prov.scan_security(session, conn, regions)
        except ProviderError as e:
            errors.append(f"security:{e.reason}")
    cost_ran: set[str] = set()
    if "cost" in kinds:
        try:
            cost_raw, cost_ran = prov.scan_cost(session, conn, regions)
            raw = raw + cost_raw
        except ProviderError as e:
            errors.append(f"cost:{e.reason}")
    if "cost" in kinds and not any(e.startswith("cost:") for e in errors) and hasattr(prov, "estimate_cost"):
        _save_estimate(db, tenant_id, prov, session, conn, regions, refs, scan.id, actor)
    if len(errors) == len(kinds):
        scan.status, scan.reason, scan.finished_at = "failed", ",".join(errors)[:80], m.now()
        audit(db, tenant_id, actor, "watchdog.scan_failed", "watchdog_scan", scan.id, scan.reason)
        adapters.record_scan(db, tenant_id, "cloud", "failed", scan.started_at, scan.reason)
        db.commit()
        return scan, []
    security_ok = "security" in kinds and not any(e.startswith("security:") for e in errors)
    ran = ({r.check_id for r in raw if r.category == "security"} if security_ok else set()) | cost_ran
    new = []
    for ref in refs:
        # one account: everything belongs to it. Several (Azure subscriptions): each finding names its own, and a finding
        # that names none of ours is dropped rather than guessed at.
        mine = raw if len(refs) == 1 else [r for r in raw if r.account_ref == ref]
        new += reconcile(db, tenant_id, mine, m.now(), ran, provider=prov.name, account_ref=ref)
    scan.status, scan.finished_at, scan.findings_new = "done", m.now(), len(new)
    scan.reason = ",".join(errors)[:80] or None                  # set on a done scan = partial result
    scan.findings_open = len(db.scalars(select(m.WatchdogFinding.id).where(
        m.WatchdogFinding.tenant_id == tenant_id, m.WatchdogFinding.provider == prov.name,
        m.WatchdogFinding.status != "resolved")).all())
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
    names = connected_providers(db, tenant_id)
    if not names:
        raise ScanRefused("no_connection")
    kinds = _kinds_of(kinds)
    refusal: ScanRefused | None = None
    for name in names:
        try:
            _busy(db, tenant_id, name, kinds, enforce_interval, now)
            return                                           # at least one cloud can be scanned now
        except ScanRefused as e:
            if e.reason == "already_running":
                raise
            refusal = refusal or e
    raise refusal or ScanRefused("no_connection")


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
        t = card(f.check_id, f.provider)["title"]
        titles[t] = titles.get(t, 0) + 1
    listing = "; ".join(f"{t} ({n})" if n > 1 else t for t, n in list(titles.items())[:5])
    if len(titles) > 5:
        listing += f"; and {len(titles) - 5} more kinds"
    where = " and ".join(PROVIDER_LABEL.get(p, p) for p in sorted({f.provider for f in high}))
    text = (f"Security alert: Cloud Watchdog found {len(high)} new high-severity issue{'s' if len(high) != 1 else ''} "
            f"in your {where} account: {listing}. Review them on the Cloud Watchdog page; fix steps are shown for each. "
            "Nothing was changed automatically.")
    ticket = m.Ticket(tenant_id=tenant_id, requester_id=admins[0].id, text=text, category="security_alert",
                      status="escalated", classifier="rules")
    db.add(ticket)
    db.flush()
    audit(db, tenant_id, "system", "ticket.created", "ticket", ticket.id, "security_alert")
    for f in high:
        f.alerted_at = m.now()
    summary = f"{len(high)} new high-severity {where} issue(s): {listing}"[:500]
    for a in admins:
        notify(db, tenant_id, a.id, ticket.id, "watchdog_alert", detail=summary)
    return ticket


def reconcile(db: Session, tenant_id: int, raw: list[RawFinding], now, ran: set[str] | None = None,
              provider: str = "aws", account_ref: str = "") -> list[m.WatchdogFinding]:
    """Failing results become findings (new, or reopened); a finding whose check ran and now passes
    is marked resolved. Findings of checks that did not report are left alone, so a scanner that
    silently skipped a check cannot make problems look fixed. Only findings of THIS provider and
    account are looked at, so a scan of one cloud can never resolve another cloud's findings."""
    existing = {(f.check_id, f.resource, f.region): f for f in db.scalars(select(m.WatchdogFinding).where(
        m.WatchdogFinding.tenant_id == tenant_id, m.WatchdogFinding.provider == provider,
        m.WatchdogFinding.account_ref == account_ref))}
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
                                  est_monthly_saving_cents=r.saving_cents, provider=provider, account_ref=account_ref,
                                  currency=r.currency)
            db.add(f)
            existing[key] = f
            new.append(f)
        else:
            f.severity, f.last_seen_at, f.est_monthly_saving_cents, f.currency = r.severity, now, r.saving_cents, r.currency
            if f.status == "resolved":
                f.status, f.alerted_at = "new", None
                new.append(f)
    for key, f in existing.items():
        if key not in seen_fail and f.check_id in ran and f.status != "resolved":
            f.status = "resolved"
    db.flush()
    return new


def scan_all(db: Session, aws: AwsConnector | None, runner: ScanRunner | None, providers: dict[str, CloudProvider] | None = None) -> dict:
    """The scheduled job: every tenant with the module on and a connection. One tenant's failure
    never stops the others."""
    out = {"tenants": 0, "scanned": 0, "skipped": 0, "failed": 0, "new_findings": 0}
    aws_ids = select(m.AwsConnection.tenant_id)
    other_ids = select(m.CloudConnection.tenant_id)
    tids = db.scalars(select(m.Tenant.id).where(enabled_clause("cloud"), m.Tenant.id.in_(aws_ids.union(other_ids)))
                      .order_by(m.Tenant.id)).all()
    for tid in tids:
        out["tenants"] += 1
        try:
            scan, new = run_scan(db, tid, aws, runner, providers=providers)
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
