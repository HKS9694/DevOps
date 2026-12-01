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

# storage checks that, when open, mean something is stored unencrypted ("no"); transport checks mean encryption is only partly in place
ENCRYPTION_CHECKS = {
    "s3_bucket_default_encryption": "no", "ec2_ebs_volume_encryption": "no", "ec2_ebs_default_encryption": "no", "rds_instance_storage_encrypted": "no",
    "efs_encryption_at_rest_enabled": "no", "s3_bucket_secure_transport_policy": "partly", "elbv2_ssl_listeners": "partly",
}
RETENTION_CHECKS = {"cloudtrail_multi_region_enabled": "no", "cloudwatch_log_group_retention_policy_specific_days_enabled": "partly"}


@dataclass(frozen=True)
class Suggestion:
    control_id: str
    source: str                    # mfa | log_retention | encryption | runbook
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


def _cloud_ready(db: Session, tenant_id: int):
    t = db.get(m.Tenant, tenant_id)
    conn = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    scan = db.scalar(select(m.WatchdogScan).where(m.WatchdogScan.tenant_id == tenant_id, m.WatchdogScan.status == "done").order_by(m.WatchdogScan.id.desc()))
    if not module_enabled(t, "cloud") or conn is None or conn.status != "connected" or scan is None:
        return None
    return (scan.finished_at or scan.started_at).strftime("%Y-%m-%d")


def encryption(db: Session, tenant_id: int) -> tuple[str | None, str, str | None]:
    when = _cloud_ready(db, tenant_id)
    if when is None:
        return None, "", "cloud_watchdog_not_ready"
    open_ = {f for f in db.scalars(select(m.WatchdogFinding.check_id).where(
        m.WatchdogFinding.tenant_id == tenant_id, m.WatchdogFinding.status.in_(["new", "acknowledged"]), m.WatchdogFinding.check_id.in_(list(ENCRYPTION_CHECKS))))}
    if open_:
        value = "no" if any(ENCRYPTION_CHECKS[c] == "no" for c in open_) else "partly"
        return value, f"Cloud Watchdog's encryption checks found {len(open_)} open problem(s) in your AWS account (scan of {when}).", None
    return "partly", (f"Cloud Watchdog's encryption checks found no problem in your AWS account (scan of {when}). They cannot see laptops, "
                      "other clouds or software services: confirm those yourself."), None


def runbook(db: Session, tenant_id: int) -> tuple[str | None, str, str | None]:
    """Only whether a document was attached as evidence for the incident plan. We cannot judge its content, so this is never better than 'partly'."""
    rows = list(db.scalars(select(m.EvidenceFile).where(m.EvidenceFile.tenant_id == tenant_id, m.EvidenceFile.control_id == "inc-plan",
                                                        m.EvidenceFile.status == "clean").order_by(m.EvidenceFile.id.desc())))
    if not rows:
        return None, "", "no_evidence_uploaded"
    latest = (rows[0].uploaded_at or m.now()).strftime("%Y-%m-%d")
    return "partly", (f"{len(rows)} document(s) are attached as evidence for the incident plan (latest {latest}). We cannot read it: confirm that it says who leads, "
                      "who to call and how to contain and record an incident, and that it has been practised."), None


SOURCES = {"mfa": lambda db, tid, pf: mfa(db, tid, pf), "log_retention": lambda db, tid, pf: log_retention(db, tid),
           "encryption": lambda db, tid, pf: encryption(db, tid), "runbook": lambda db, tid, pf: runbook(db, tid)}


def suggest(db: Session, tenant_id: int, controls, provider_for: ProviderFactory) -> list[Suggestion]:
    """One suggestion per control that has an auto source. Each source is queried once."""
    cache: dict[str, tuple[str | None, str, str | None]] = {}
    out = []
    for c in controls:
        if c.auto_source is None:
            continue
        if c.auto_source not in cache:
            cache[c.auto_source] = SOURCES[c.auto_source](db, tenant_id, provider_for)
        value, detail, reason = cache[c.auto_source]
        out.append(Suggestion(c.id, c.auto_source, value, detail, reason))
    return out
