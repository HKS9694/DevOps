"""Alembic must use the same database settings as the application (DATABASE_URL or the DB_* settings)."""
import re
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def alembic_url(env: dict) -> str:
    code = ("from alembic.config import Config\nfrom alembic import context\n"
            "import runpy, sys\n"
            "from unittest import mock\n"
            "cfg = Config('alembic.ini')\n"
            "with mock.patch('alembic.context.config', cfg, create=True), mock.patch('alembic.context.is_offline_mode', lambda: True), "
            "mock.patch('alembic.context.configure'), mock.patch('alembic.context.begin_transaction'), mock.patch('alembic.context.run_migrations'):\n"
            "    runpy.run_path('migrations/env.py')\n"
            "print(cfg.get_main_option('sqlalchemy.url'))\n")
    r = subprocess.run([sys.executable, "-c", code], cwd=BACKEND, env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(BACKEND), **env},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().splitlines()[-1]


def test_db_settings_without_database_url_build_a_postgresql_url():
    url = alembic_url({"DB_HOST": "db.internal", "DB_USER": "app", "DB_PASSWORD": "p@ss/w%rd", "DB_NAME": "helpdesk", "DB_SSLMODE": "disable"})
    assert url.startswith("postgresql+psycopg2://app:") and "@db.internal:5432/helpdesk" in url and "sslmode=disable" in url
    assert "sqlite" not in url
    assert ":p%40ss%2Fw%25rd@" in url              # the password's @ / % are escaped, so it cannot break the URL


def test_database_url_wins_and_nothing_set_still_means_local_sqlite():
    assert alembic_url({"DATABASE_URL": "postgresql+psycopg2://u:p@h/db"}) == "postgresql+psycopg2://u:p@h/db"
    assert re.match(r"sqlite:///", alembic_url({}))
