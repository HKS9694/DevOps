"""Batch jobs. Run from cron / a scheduler:  python -m app.jobs qa [limit]"""
import os
import sys

from app import enquiry, freescan, qa
from app.agents import findings as agent_findings
from app.alerts import delivery as alert_delivery
from app.db import SessionLocal
from app.deps import (
    get_ai,
    get_aws_connector,
    get_breach_source,
    get_dns,
    get_email_sender,
    get_provider_factory,
)
from app.leaks import scan_all
from app.security_core import notify as security_notify
from app.shadow_ai import findings as shadow_findings
from app.tenant_status import active_clause
from app.watchdog.service import scan_all as watchdog_scan_all


def main(argv: list[str]) -> int:
    if argv and argv[0] == "qa":
        limit = int(argv[1]) if len(argv) > 1 else 100
        with SessionLocal() as db:
            print(qa.score_unscored(db, get_ai(), limit))
        return 0
    if argv and argv[0] == "leaks":
        source = get_breach_source()
        if source is None:
            print("no breach data source configured (HIBP_API_KEY)")
            return 1
        with SessionLocal() as db:
            print(scan_all(db, source, get_dns(), pace=float(os.environ.get("LEAKS_PACE_SECONDS", "1.6"))))
            print(security_notify.deliver_queued(db, get_email_sender()))
            alert_delivery.run(db)
        return 0
    if argv and argv[0] == "watchdog":
        from app.deps import get_cloud_providers
        providers = get_cloud_providers()
        if not providers:
            print("Cloud Watchdog not configured (WATCHDOG_AWS_ACCOUNT_ID)")
            return 1
        with SessionLocal() as db:
            print(watchdog_scan_all(db, None, None, providers=providers))
            print(security_notify.deliver_queued(db, get_email_sender()))
            alert_delivery.run(db)
        return 0
    if argv and argv[0] == "refresh-prices":
        from app import deps
        from app.watchdog import prices
        from app.watchdog.service import default_regions
        with SessionLocal() as db:
            out = prices.refresh(db, deps.get_price_source(), prices.regions_in_use(db, default_regions()))
            az = prices.refresh(db, deps.get_azure_price_source(), prices.azure_regions_in_use(db, prices.AZURE_DEFAULT_REGIONS), provider="azure")
        print(out, az)
        return 0 if out["status"] != "failed" or az["status"] != "failed" else 1
    if argv and argv[0] == "deliver-alerts":
        with SessionLocal() as db:
            print(alert_delivery.run(db))
        return 0
    if argv and argv[0] == "schedule-tick":
        from app.cloud import scheduler
        from app.deps import get_queue
        from app.queue import run_scheduled_scan
        queue = get_queue()
        with SessionLocal() as db:
            print(scheduler.tick(db, lambda tid, kinds, ids: queue.enqueue(run_scheduled_scan, tid, kinds, ids)))
            alert_delivery.run(db)             # also retries alerts that failed for a temporary reason
        return 0
    if argv and argv[0] == "keys":
        from sqlalchemy import select

        from app import models as m
        from app.keys import service as keys_service
        from app.security_core.plans import module_enabled
        with SessionLocal() as db:
            out = {}
            for tid in db.scalars(select(m.Tenant.id).where(active_clause()).order_by(m.Tenant.id)).all():
                if not module_enabled(db.get(m.Tenant, tid), "keys"):
                    continue
                try:
                    out[tid] = keys_service.sync(db, tid, get_aws_connector(), get_provider_factory())
                    out[tid]["reminders"] = keys_service.send_reminders(db, tid)
                    db.commit()
                except Exception:  # noqa: BLE001 - one tenant never blocks the others
                    db.rollback()
                    out[tid] = "failed"
            print(out)
            print(security_notify.deliver_queued(db, get_email_sender()))
            alert_delivery.run(db)
        return 0
    if argv and argv[0] == "backups":
        from sqlalchemy import select

        from app import models as m
        from app.backups import service as backups_service
        from app.security_core.plans import module_enabled
        connector = get_aws_connector()
        if connector is None:
            print("Backup Restore Verifier needs WATCHDOG_AWS_ACCOUNT_ID")
            return 1
        with SessionLocal() as db:
            out = {}
            for tid in db.scalars(select(m.Tenant.id).where(active_clause()).order_by(m.Tenant.id)).all():
                if not module_enabled(db.get(m.Tenant, tid), "backups"):
                    continue
                try:
                    out[tid] = backups_service.sync(db, tid, connector)
                    db.commit()
                except Exception:  # noqa: BLE001 - one tenant never blocks the others
                    db.rollback()
                    out[tid] = "failed"
            print(out)
            print(security_notify.deliver_queued(db, get_email_sender()))
            alert_delivery.run(db)
        return 0
    if argv and argv[0] == "security-daily":
        from app.security_core.daily import run_daily
        with SessionLocal() as db:
            print(run_daily(db, get_email_sender()))
        return 0
    if argv and argv[0] == "security-backfill":
        from sqlalchemy import select

        from app import models as m
        from app.security_core import adapters
        with SessionLocal() as db:
            out = {}
            for tid in db.scalars(select(m.Tenant.id).where(active_clause()).order_by(m.Tenant.id)).all():
                try:
                    out[tid] = adapters.backfill(db, tid)
                    db.commit()
                except Exception:  # noqa: BLE001 - one tenant never blocks the others
                    db.rollback()
                    out[tid] = "failed"
            print(out)
        return 0
    if argv and argv[0] == "reencrypt":
        from app import rekey
        with SessionLocal() as db:
            print(rekey.reencrypt_all(db))
        return 0
    if argv and argv[0] == "purge":
        with SessionLocal() as db:
            out = freescan.purge(db)
            out["shadow_ai_events_deleted"] = shadow_findings.purge(db)
            out["agent_actions_deleted"] = agent_findings.purge(db)
            out["enquiries_deleted"] = enquiry.purge(db)
            from app.cloud import scheduler as cloud_scheduler
            out["schedule_runs_deleted"] = cloud_scheduler.purge(db)
            print(out)
        return 0
    print("usage: python -m app.jobs qa [limit] | leaks | watchdog | keys | backups | schedule-tick | deliver-alerts | refresh-prices | purge | reencrypt | security-backfill | security-daily")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
