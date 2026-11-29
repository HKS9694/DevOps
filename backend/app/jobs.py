"""Batch jobs. Run from cron / a scheduler:  python -m app.jobs qa [limit]"""
import sys

from app import qa
from app.db import SessionLocal
from app.deps import get_ai


def main(argv: list[str]) -> int:
    if not argv or argv[0] != "qa":
        print("usage: python -m app.jobs qa [limit]")
        return 2
    limit = int(argv[1]) if len(argv) > 1 else 100
    with SessionLocal() as db:
        print(qa.score_unscored(db, get_ai(), limit))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
