"""The shared findings layer of Product B.

Every module reports through `upsert_finding`: the same issue seen again updates `last_seen` instead of
creating a duplicate; an issue that was marked fixed but is seen again is reopened; an acknowledged or
ignored issue stays as the person left it. Every status change is audited in the same transaction.
Audit rows carry the finding id, module and severity, never the dedupe key (it can hold an address or a resource id).
"""
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.services import audit

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("open", "acknowledged", "fixed", "ignored")
MODULES = ("leaks", "cloud", "shadow_ai", "keys", "backups", "agent_firewall")
ACTIVE = ("open", "acknowledged")           # statuses that still count as risk


class FindingError(Exception):
    """kind: bad_severity | bad_module | bad_status | not_found"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def upsert_finding(db: Session, tenant_id: int, module: str, dedupe_key: str, severity: str, title: str,
                   why: str = "", fix: str = "", source: tuple[str, int] | None = None, fix_action: str | None = None,
                   now: datetime | None = None, reopen: bool = True) -> tuple[m.SecurityFinding, bool]:
    """Returns (finding, is_new) where is_new is true for a brand-new finding or one that was fixed and is back
    (the cases that deserve an alert). `reopen=False` is for re-synchronising from stored data rather than a fresh
    sighting: a finding someone marked fixed then stays fixed."""
    if severity not in SEVERITIES:
        raise FindingError("bad_severity")
    if module not in MODULES:
        raise FindingError("bad_module")
    now = now or m.now()
    key = dedupe_key[:200]
    f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == module,
                                                  m.SecurityFinding.dedupe_key == key))
    if f is None:
        f = m.SecurityFinding(tenant_id=tenant_id, module=module, dedupe_key=key, severity=severity, title=title[:200], why=why, fix=fix,
                              source_table=source[0] if source else None, source_id=source[1] if source else None,
                              fix_action=fix_action, first_seen=now, last_seen=now)
        db.add(f)
        db.flush()
        audit(db, tenant_id, "system", "security.finding_created", "security_finding", f.id, f"{module} {severity}")
        return f, True
    f.last_seen, f.severity, f.title, f.why, f.fix, f.fix_action = now, severity, title[:200], why, fix, fix_action
    if source:
        f.source_table, f.source_id = source
    if f.status == "fixed" and reopen:
        f.status, f.status_changed_at, f.alerted_at = "open", now, None
        audit(db, tenant_id, "system", "security.finding_reopened", "security_finding", f.id, f"{module} {severity}")
        return f, True
    return f, False


def mark_fixed(db: Session, tenant_id: int, module: str, dedupe_key: str, now: datetime | None = None) -> bool:
    """A scan no longer sees the issue. Only active findings change; returns whether one did."""
    f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == module,
                                                  m.SecurityFinding.dedupe_key == dedupe_key[:200]))
    if f is None or f.status not in ACTIVE:
        return False
    f.status, f.status_changed_at = "fixed", now or m.now()
    audit(db, tenant_id, "system", "security.finding_status", "security_finding", f.id, f"{f.module} {f.severity}: active->fixed (not seen again)")
    return True


def set_status(db: Session, tenant_id: int, finding_id: int, new_status: str, actor: str) -> m.SecurityFinding:
    if new_status not in STATUSES:
        raise FindingError("bad_status")
    f = db.scalar(select(m.SecurityFinding).where(m.SecurityFinding.id == finding_id, m.SecurityFinding.tenant_id == tenant_id))
    if f is None:
        raise FindingError("not_found")
    if f.status != new_status:
        old, f.status, f.status_changed_at = f.status, new_status, m.now()
        audit(db, tenant_id, actor, "security.finding_status", "security_finding", f.id, f"{f.module} {f.severity}: {old}->{new_status}")
    return f
