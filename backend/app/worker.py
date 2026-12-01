"""Background worker: runs queued jobs (leak scans, Watchdog scans) from Redis with RQ.

    python -m app.worker

Needs REDIS_URL (and DATABASE_URL like the API). Exits with an error if Redis is not configured so a
mis-configured task fails visibly instead of idling."""
import logging
import os
import sys


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    url = os.environ.get("REDIS_URL", "")
    if not url:
        print("REDIS_URL is not set", file=sys.stderr)
        return 1
    import redis
    from rq import Queue, Worker
    from rq.serializers import JSONSerializer  # must match the queue: never unpickle job data
    conn = redis.Redis.from_url(url)
    Worker([Queue("default", connection=conn, serializer=JSONSerializer)], connection=conn,
           serializer=JSONSerializer).work(with_scheduler=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
