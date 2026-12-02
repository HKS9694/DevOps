"""Re-encrypt stored credentials under the newest ENCRYPTION_KEY.

Rotation: (1) put the new key FIRST in ENCRYPTION_KEY, keeping the old one ("new,old"), on every service and
deploy; (2) run `python -m app.jobs reencrypt`; (3) remove the old key from ENCRYPTION_KEY and deploy.
The job is idempotent, never logs or audits a value, and leaves a value alone if no listed key can read it."""
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.services import audit

# (model, encrypted column, tenant-scoped?)
TARGETS = [
    (m.SlackWorkspace, "bot_token_enc", True),
    (m.IdentityIntegration, "config_enc", True),
    (m.TeamsBot, "app_secret_enc", True),
    (m.AwsConnection, "external_id_enc", True),
    (m.CloudConnection, "secret_enc", True),
    (m.FreeScan, "email_enc", False),          # short-lived; not tied to a company
]


@dataclass
class Report:
    rotated: int = 0
    already_current: int = 0
    unreadable: int = 0


def reencrypt_all(db: Session) -> Report:
    report = Report()
    per_tenant: dict[int, int] = {}
    for model, column, tenant_scoped in TARGETS:
        for row in db.scalars(select(model)):
            value = getattr(row, column)
            if not value:
                continue
            try:
                if crypto.uses_primary_key(value):
                    report.already_current += 1
                    continue
                setattr(row, column, crypto.rotate(value))
            except crypto.CryptoError:
                report.unreadable += 1
                continue
            report.rotated += 1
            if tenant_scoped:
                per_tenant[row.tenant_id] = per_tenant.get(row.tenant_id, 0) + 1
        db.flush()
    for tenant_id, n in per_tenant.items():
        audit(db, tenant_id, "system", "crypto.reencrypted", "tenant", tenant_id, f"{n} value(s)")
    db.commit()
    return report
