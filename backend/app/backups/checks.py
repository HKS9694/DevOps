"""The rules behind the backup findings, the readiness percentage and the recovery-time estimate. Pure functions."""
from dataclasses import dataclass

DEFAULT_FRESHNESS_HOURS = 26
FRESHNESS_LIMITS = (1, 168)
FIXED_MINUTES = {"rds": 20, "dynamodb": 15, "efs": 10, "ebs": 10, "s3": 5}
GB_PER_HOUR = {"rds": 150, "dynamodb": 100, "efs": 200, "ebs": 300, "s3": 500}
COORDINATION_MINUTES = 30
CODES = ("not_backed_up", "stale", "failed", "not_immutable", "no_copy")


@dataclass(frozen=True)
class Check:
    code: str
    severity: str
    title: str
    why: str
    fix: str


def is_critical(type_: str, in_use: bool, tagged: bool, override: bool | None) -> bool:
    """The admin's choice wins. Otherwise: databases, tables and file systems; disks that are in use; anything tagged critical."""
    if override is not None:
        return override
    return tagged or type_ in ("rds", "dynamodb", "efs") or (type_ == "ebs" and in_use)


def evaluate(*, name: str, type_: str, covered: bool, age_hours: float | None, last_failed: bool, immutable: bool, cross_region: bool,
             freshness_hours: int) -> list[Check]:
    """age_hours is the age of the newest successful backup (None: never). Only meaningful for critical resources."""
    if not covered:
        return [Check("not_backed_up", "critical", f"No backup found: {name}",
                      "If this is lost, deleted or encrypted by ransomware there is nothing to restore from.",
                      "Add it to a backup plan (for example AWS Backup) and run the first backup.")]
    out: list[Check] = []
    if type_ != "s3":
        if age_hours is None:
            out.append(Check("stale", "high", f"No successful backup yet: {name}", "A backup plan exists but no backup has completed, so nothing can be restored yet.",
                             "Check the backup plan and its latest job, then run a backup."))
        elif age_hours > freshness_hours:
            out.append(Check("stale", "high", f"Last good backup is {int(age_hours)} hours old: {name}",
                             f"Anything changed since then would be lost. Expected at least one backup every {freshness_hours} hours.",
                             "Check why scheduled backups are not completing."))
    if last_failed:
        out.append(Check("failed", "high", f"The latest backup job failed: {name}", "A failing backup job usually means later backups are missing too.",
                         "Open the job in AWS Backup or the service console and fix the reported cause."))
    if not immutable:
        out.append(Check("not_immutable", "high", f"Backups can be deleted: {name}",
                         "Ransomware or a compromised admin account can delete backups that are not locked.",
                         "Use an AWS Backup vault with Vault Lock, or S3 Object Lock, so backups cannot be removed during the retention period."))
    if not cross_region:
        out.append(Check("no_copy", "medium", f"No copy in another region: {name}", "A problem that affects one region would take the backups with it.",
                         "Add a cross-region copy rule to the backup plan (or replication for S3)."))
    return out


def estimate_seconds(type_: str, size_gb: float, measured: int | None) -> int:
    if measured:
        return measured
    return int(FIXED_MINUTES.get(type_, 20) * 60 + size_gb / GB_PER_HOUR.get(type_, 100) * 3600)


def recovery(estimates: list[tuple[str, int, bool]]) -> dict:
    """(name, seconds, measured?) per critical resource. Assumes restores run in parallel: the longest one plus a coordination allowance.
    A rough estimate, not a promise."""
    if not estimates:
        return {"seconds": None, "longest": None, "all_measured": False, "basis": "none"}
    name, secs, _ = max(estimates, key=lambda e: e[1])
    return {"seconds": secs + COORDINATION_MINUTES * 60, "longest": name, "all_measured": all(m for _, _, m in estimates),
            "basis": "measured" if all(m for _, _, m in estimates) else "estimate"}
