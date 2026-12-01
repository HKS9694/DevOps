"""Auto-evidence: suggested answers from data we can already read. Suggestions only. Nothing is
written until an admin accepts it, the accepted answer is recorded as source=auto with what was
checked and when, and the admin can override it. We never suggest "yes" on weak evidence: log
retention can at best be "partly" because the checks cannot see how long data is kept or where."""
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.integrations import ProviderError, ProviderFactory
from app.security_core.plans import module_enabled

RETENTION_CHECKS = {"cloudtrail_multi_region_enabled": "no", "cloudwatch_log_group_retention_policy_specific_days_enabled": "partly"}


@dataclass(frozen=True)
class Suggestion:
    control_id: str
    source: str                    # mfa | log_retention
    value: str | None              # yes | partly | no, or None when unavailable
    detail: str
    reason: str | None = None      # why unavailable (safe code)


def _today() -> str:
    return m.now().strftime("%Y-%m-%d")


def mfa(db: Session, tenant_id: int, provider_for: ProviderFactory) -> tuple[str | None, str, str | None]:
    try:
        s = provider_for(db, tenant_id).mfa_summary()
    except ProviderError as e:
        return None, "", str(e)[:60] or "provider_error"
    if s.total <= 0:
        return None, "", "no_accounts"
    value = "yes" if s.enrolled == s.total else "no" if s.enrolled == 0 else "partly"
    return value, f"Your identity provider reports {s.enrolled} of {s.total} accounts with multi-factor sign-in (checked {_today()}).", None


def log_retention(db: Session, tenant_id: int) -> tuple[str | None, str, str | None]:
    t = db.get(m.Tenant, tenant_id)
    conn = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    scan = db.scalar(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id == tenant_id, m.WatchdogScan.status == "done")
                     .order_by(m.WatchdogScan.id.desc()))
    if not module_enabled(t, "cloud") or conn is None or conn.status != "connected" or scan is None:
        return None, "", "cloud_watchdog_not_ready"
    open_ = {f for f in db.scalars(select(m.WatchdogFinding.check_id).where(
        m.WatchdogFinding.tenant_id == tenant_id, m.WatchdogFinding.status.in_(["new", "acknowledged"]),
        m.WatchdogFinding.check_id.in_(list(RETENTION_CHECKS))))}
    when = (scan.finished_at or scan.started_at).strftime("%Y-%m-%d")
    if open_:
        value = "no" if any(RETENTION_CHECKS[c] == "no" for c in open_) else "partly"
        return value, f"Cloud Watchdog's logging checks found {len(open_)} open problem(s) (scan of {when}).", None
    return "partly", (f"Cloud Watchdog's logging checks found no problem (scan of {when}). They cannot see how long logs are kept "
                      "overall or where they are stored: confirm the retention period and, where required, the location yourself."), None


def suggest(db: Session, tenant_id: int, controls, provider_for: ProviderFactory) -> list[Suggestion]:
    """One suggestion per control that has an auto source. Each source is queried once."""
    cache: dict[str, tuple[str | None, str, str | None]] = {}
    out = []
    for c in controls:
        if c.auto_source is None:
            continue
        if c.auto_source not in cache:
            cache[c.auto_source] = (mfa(db, tenant_id, provider_for) if c.auto_source == "mfa" else log_retention(db, tenant_id))
        value, detail, reason = cache[c.auto_source]
        out.append(Suggestion(c.id, c.auto_source, value, detail, reason))
    return out
