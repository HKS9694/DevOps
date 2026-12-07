"""Background jobs behind an interface. Production uses RQ (Redis); tests run jobs inline.
The scheduler (cron or rq-scheduler) is deployment work: it just enqueues `run_leak_scan` daily."""
import os
from collections.abc import Callable
from typing import Protocol

from app.alerts import delivery as alert_delivery


class JobQueue(Protocol):
    def enqueue(self, func: Callable, *args) -> str: ...


class InlineQueue:
    """Runs the job immediately (tests, local development)."""

    def __init__(self):
        self.ran: list[str] = []

    def enqueue(self, func, *args):
        self.ran.append(func.__name__)
        func(*args)
        return "inline"


class RqQueue:
    def __init__(self, url: str | None = None, name: str = "default"):
        url = url or os.environ.get("REDIS_URL", "")
        if not url:
            raise RuntimeError("REDIS_URL is not set")
        import redis
        from rq import Queue
        from rq.serializers import JSONSerializer
        # JSON, never pickle: the default RQ serializer would run attacker-chosen code in the worker
        # if anyone could write to Redis. Job arguments here are plain numbers and strings.
        self._queue = Queue(name, connection=redis.Redis.from_url(url), serializer=JSONSerializer)

    def enqueue(self, func, *args):
        return self._queue.enqueue(func, *args, job_timeout=3600).id


def run_leak_scan() -> dict:
    """The job body (importable by RQ workers)."""
    from app.db import SessionLocal
    from app.deps import get_breach_source, get_dns
    from app.leaks import scan_all
    source = get_breach_source()
    if source is None:
        return {"skipped": "no breach data source configured"}
    from app.deps import get_email_sender
    from app.security_core import notify
    with SessionLocal() as db:
        result = scan_all(db, source, get_dns(), pace=float(os.environ.get("LEAKS_PACE_SECONDS", "1.6")))
        notify.deliver_queued(db, get_email_sender())
        alert_delivery.run(db)
        return result


def run_scheduled_scan(tenant_id: int, kinds: list, schedule_ids: list) -> dict:
    """Job body for a scan the schedule tick queued (importable by RQ workers; arguments are plain JSON)."""
    from app.cloud import scheduler
    from app.db import SessionLocal
    from app.deps import get_cloud_providers, get_email_sender
    from app.security_core import notify
    from app.watchdog.service import run_scan
    providers = get_cloud_providers()
    if not providers:
        return {"skipped": "not configured"}
    with SessionLocal() as db:
        status = scheduler.run_due(db, tenant_id, list(kinds), list(schedule_ids),
                                   lambda d, tid, ks: run_scan(d, tid, None, None, actor="schedule", kinds=ks, providers=providers)[0])
        notify.deliver_queued(db, get_email_sender())
        alert_delivery.run(db)
    return {"status": status}


def run_watchdog_scan(tenant_id: int) -> dict:
    """Job body for one tenant's Cloud Watchdog scan (importable by RQ workers)."""
    from app.db import SessionLocal
    from app.deps import get_cloud_providers
    from app.watchdog.service import ScanRefused, run_scan
    providers = get_cloud_providers()
    if not providers:
        return {"skipped": "not configured"}
    from app.deps import get_email_sender
    from app.security_core import notify
    with SessionLocal() as db:
        try:
            scan, new = run_scan(db, tenant_id, None, None, actor="system", providers=providers)
        except ScanRefused as e:
            return {"skipped": e.reason}
        notify.deliver_queued(db, get_email_sender())
        alert_delivery.run(db)
    return {"status": scan.status, "new_findings": len(new)}
