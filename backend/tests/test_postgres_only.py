"""Checks that only mean something on PostgreSQL. They run when TEST_DATABASE_URL points at a throwaway
PostgreSQL server (CI starts one); otherwise they are skipped. Each test builds its own database with the
real migrations, so they also prove the migrations apply."""
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

URL = os.environ.get("TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not URL.startswith("postgresql"), reason="needs TEST_DATABASE_URL (PostgreSQL)")
BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture()
def migrated():
    admin = create_engine(URL, isolation_level="AUTOCOMMIT")
    name = f"mig_{uuid.uuid4().hex[:10]}"
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    url = make_url(URL).set(database=name)
    env = {**os.environ, "DATABASE_URL": url.render_as_string(hide_password=False)}
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    engine = create_engine(url)
    yield engine, env
    engine.dispose()
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
    admin.dispose()


def add_audit_row(conn):
    conn.execute(text("INSERT INTO tenants (name, api_key_hash) VALUES ('A', 'h')"))
    conn.execute(text("INSERT INTO audit_log (tenant_id, actor, event, entity, detail, created_at) VALUES (1, 'x', 'e', 'ent', 'secret-free detail', now())"))


def test_all_migrations_apply_and_match_the_models(migrated):
    engine, env = migrated
    r = subprocess.run([sys.executable, "-m", "alembic", "check"], cwd=BACKEND, env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "No new upgrade operations" in r.stdout + r.stderr


def test_audit_rows_can_be_added_but_not_changed_removed_or_truncated(migrated):
    engine, _ = migrated
    with engine.begin() as conn:
        add_audit_row(conn)
    for stmt in ("UPDATE audit_log SET detail = 'tampered'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(DBAPIError, match="append-only"):
            with engine.begin() as conn:
                conn.execute(text(stmt))
    with engine.connect() as conn:
        assert conn.execute(text("SELECT detail FROM audit_log")).scalar_one() == "secret-free detail"
    with engine.begin() as conn:                              # appending still works
        conn.execute(text("INSERT INTO audit_log (tenant_id, actor, event, entity, detail, created_at) VALUES (1, 'y', 'e2', 'ent', '', now())"))
        assert conn.execute(text("SELECT count(*) FROM audit_log")).scalar_one() == 2


def test_a_deliberate_purge_is_possible_only_for_deletes_and_only_inside_the_transaction(migrated):
    engine, _ = migrated
    with engine.begin() as conn:
        add_audit_row(conn)
    with pytest.raises(DBAPIError):                           # the switch does not allow editing history
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL app.audit_purge = 'on'"))
            conn.execute(text("UPDATE audit_log SET detail = 'tampered'"))
    with pytest.raises(DBAPIError):
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL app.audit_purge = 'on'"))
            conn.execute(text("TRUNCATE audit_log"))
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL app.audit_purge = 'on'"))
        assert conn.execute(text("DELETE FROM audit_log WHERE tenant_id = 1")).rowcount == 1
    with pytest.raises(DBAPIError):                           # SET LOCAL ended with that transaction
        with engine.begin() as conn:
            add_audit_row_again = text("INSERT INTO audit_log (tenant_id, actor, event, entity, detail, created_at) VALUES (1, 'z', 'e', 'ent', '', now())")
            conn.execute(add_audit_row_again)
            conn.execute(text("DELETE FROM audit_log"))


def test_downgrade_removes_the_trigger_again(migrated):
    engine, env = migrated
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0014"], cwd=BACKEND, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-500:]
    with engine.begin() as conn:
        add_audit_row(conn)
        conn.execute(text("DELETE FROM audit_log"))           # no trigger any more


def add_agent_action(conn, age_days=0):
    conn.execute(text("INSERT INTO tenants (name, api_key_hash) VALUES ('A', 'h')"))
    conn.execute(text("INSERT INTO ai_agents (tenant_id, name, token_hash, internal, status, created_by, created_at) VALUES (1, 'a', 'th', false, 'active', 'x', now())"))
    conn.execute(text("INSERT INTO agent_actions (tenant_id, agent_id, tool, risk, decision, reason, untrusted, summary, created_at) "
                      f"VALUES (1, 1, 'search_kb', 'low', 'allow', 'allowed', false, '', now() - interval '{age_days} days')"))


def test_agent_action_log_is_append_only_and_only_old_rows_can_be_deleted(migrated):
    engine, _ = migrated
    with engine.begin() as conn:
        add_agent_action(conn)
    for stmt in ("UPDATE agent_actions SET reason = 'tampered'", "DELETE FROM agent_actions", "TRUNCATE agent_actions, agent_approvals"):
        with pytest.raises(DBAPIError, match="append-only"):
            with engine.begin() as conn:
                conn.execute(text(stmt))
    with engine.begin() as conn:                              # appending still works, and so does retention for rows past 180 days
        conn.execute(text("INSERT INTO agent_actions (tenant_id, agent_id, tool, decision, created_at) VALUES (1, 1, 'old_tool', 'deny', now() - interval '181 days')"))
        assert conn.execute(text("DELETE FROM agent_actions WHERE tool = 'old_tool'")).rowcount == 1
        assert conn.execute(text("SELECT count(*) FROM agent_actions")).scalar_one() == 1


def test_downgrade_to_0021_removes_the_agent_tables_and_function(migrated):
    engine, env = migrated
    r = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0021"], cwd=BACKEND, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-500:]
    with engine.connect() as conn:
        assert conn.execute(text("SELECT to_regclass('agent_actions')")).scalar_one() is None
        assert conn.execute(text("SELECT count(*) FROM pg_proc WHERE proname = 'agent_actions_guard'")).scalar_one() == 0
