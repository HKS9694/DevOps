"""Background jobs behind an interface. Production uses RQ (Redis); tests run jobs inline.
The scheduler (cron or rq-scheduler) is deployment work: it just enqueues `run_leak_scan` daily."""
import os
from collections.abc import Callable
from typing import Protocol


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
        self._queue = Queue(name, connection=redis.Redis.from_url(url))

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
    with SessionLocal() as db:
        return scan_all(db, source, get_dns(), pace=float(os.environ.get("LEAKS_PACE_SECONDS", "1.6")))
