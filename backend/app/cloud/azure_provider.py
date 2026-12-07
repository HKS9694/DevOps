"""Azure as a CloudProvider: verify the app's roles are read-only, run Prowler for the security checks (in the isolated
scanner task when it is configured), and run our own cost checks. Read-only end to end: see app/cloud/azure.py."""
import re
from collections.abc import Callable

from sqlalchemy.orm import Session

from app import crypto
from app import models as m
from app.cloud import azure_catalogue
from app.cloud.azure import AzureConfig, check_read_only
from app.cloud.azure_cost import azure_cost_findings
from app.cloud.provider import ProviderError
from app.integrations import ProviderError as AzureError
from app.services import audit
from app.watchdog.scanner import AzureTarget, RawFinding, ScanError

Factory = Callable[[AzureConfig], object]


def _code(e: Exception) -> str:
    """Provider errors already carry a short reason code; keep only code characters, never anything else."""
    return re.sub(r"[^A-Za-z0-9_:]", "", str(e))[:60] or "azure_error"


def refs_of(c: m.CloudConnection) -> list[str]:
    return [s for s in c.account_refs.split(",") if s]


def verify_connection(db: Session, c: m.CloudConnection, factory: Factory, actor: str):
    """Reads the app's roles and checks they can only read. Updates and audits the status. Returns the Azure client
    only when the access is acceptable. Runs before every scan, not just when the customer connects."""
    subs = tuple(refs_of(c))
    try:
        arm = factory(AzureConfig(c.tenant_ref, c.client_id, crypto.decrypt(c.secret_enc), subs))
    except (AzureError, crypto.CryptoError) as e:
        c.status, c.reason = "error", "unreadable_config" if isinstance(e, crypto.CryptoError) else _code(e)
        audit(db, c.tenant_id, actor, "azure.verify_failed", "cloud_connection", c.id, c.reason)
        return None
    res = check_read_only(arm, subs)
    if res.error:
        c.status, c.reason = "error", res.error
    elif not res.ok:
        c.status, c.reason = "rejected", ",".join(res.violations[:20])
    else:
        c.status, c.reason = "connected", None
    c.last_checked_at = m.now()
    ok = c.status == "connected"
    audit(db, c.tenant_id, actor, "azure.verified" if ok else "azure.verify_failed", "cloud_connection", c.id,
          "connected" if ok else f"{c.status}: {c.reason}"[:300])
    return arm if ok else None


class AzureProvider:
    name = "azure"

    def __init__(self, factory: Factory, runner):
        self._factory, self._runner = factory, runner

    def account_refs(self, conn: m.CloudConnection) -> list[str]:
        return refs_of(conn)

    def verify(self, db: Session, conn: m.CloudConnection, actor: str):
        return verify_connection(db, conn, self._factory, actor)

    def regions(self, conn: m.CloudConnection) -> list[str]:
        return []                                            # Azure scans are by subscription, not by region

    def scan_security(self, session, conn: m.CloudConnection, regions: list[str]) -> list[RawFinding]:
        target = AzureTarget(conn.tenant_ref, conn.client_id, crypto.decrypt(conn.secret_enc), tuple(refs_of(conn)))
        try:
            return self._runner.run_azure(target, azure_catalogue.SECURITY_CHECKS)
        except ScanError as e:
            raise ProviderError(e.reason) from None

    def scan_cost(self, session, conn: m.CloudConnection, regions: list[str]) -> tuple[list[RawFinding], set[str]]:
        try:
            return azure_cost_findings(session.cost_data(), tuple(refs_of(conn)))
        except AzureError as e:
            raise ProviderError(_code(e)) from None


def _estimate_azure(self, session, conn: m.CloudConnection, regions: list[str], book):
    """One estimate per subscription (each subscription is its own account in the snapshots)."""
    from app.watchdog.estimate import Estimate
    data = session.cost_data()
    out: dict[str, Estimate] = {}
    for sub in refs_of(conn):
        est = Estimate(price_date=book.dated)
        failed: list[str] = []
        try:
            vms, disks, ips = [], [], []
            for name, fn in (("vm", lambda: data.all_vms(sub)), ("disk", lambda: data.all_disks(sub)), ("ip", lambda: data.all_public_ips(sub))):
                try:
                    got = fn()
                except AzureError as e:
                    failed.append(f"{name}:{_code(e)[:30]}")
                    continue
                {"vm": vms, "disk": disks, "ip": ips}[name].extend(got)
            from app.cloud.azure_estimate import azure_lines
            est.lines = azure_lines(sub, vms, disks, ips, book)
        except AzureError:
            failed.append("inventory")
        reasons = [("inventory:" + ";".join(failed))] if failed else []
        try:
            bills = data.monthly_cost(sub, 2)
            if bills:
                last = bills[sorted(bills)[-1]]
                if {c for _, c in last.values()} <= {"USD"}:
                    est.last_month = round(sum(a for a, _ in last.values()), 2)
                else:
                    reasons.append("currency:" + ",".join(sorted({c for _, c in last.values()}))[:20])
        except AzureError as e:
            reasons.append(f"last_month:{_code(e)[:30]}")
        est.reason = ",".join(reasons) or None
        out[sub] = est
    return out


AzureProvider.estimate_cost = _estimate_azure
