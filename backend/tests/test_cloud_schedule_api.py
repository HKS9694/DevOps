import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text

from app import models as m
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of


@pytest.fixture(autouse=True)
def _no_jitter(monkeypatch):
    monkeypatch.setenv("WATCHDOG_SCHEDULE_JITTER_MINUTES", "0")


DAILY = {"frequency": "daily", "times": ["03:00", "15:00"]}


class Env:
    def __init__(self, client, Session, name="A", enable=True):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            client.put(f"/admin/tenants/{self.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")


@pytest.fixture()
def env(client, Session):
    return lambda name="A", enable=True: Env(client, Session, name, enable)


def audit_events(Session, tid):
    with Session() as db:
        return [a.event for a in db.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == tid).order_by(m.AuditLog.id))]


def test_create_read_change_pause_resume(env):
    e = env()
    r = e.client.get("/security/cloud/schedules", headers=e.admin)
    assert r.status_code == 200 and r.json()["schedules"] == [] and r.json()["timezone"] == "UTC"
    r = e.client.put("/security/cloud/schedules/security", json=DAILY, headers=e.admin)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["times"] == ["03:00", "15:00"] and body["enabled"] and body["next_run_at"] and body["runs_per_month"] == 61
    assert body["cost_note"] is None
    cost = e.client.put("/security/cloud/schedules/cost", json={"frequency": "monthly", "times": ["09:00"], "month_rule": "last"}, headers=e.admin).json()
    assert "$0.01" in cost["cost_note"] and cost["runs_per_month"] == 1
    assert [s["kind"] for s in e.client.get("/security/cloud/schedules", headers=e.admin).json()["schedules"]] == ["cost", "security"]
    p = e.client.post("/security/cloud/schedules/security/pause", headers=e.admin).json()
    assert p["enabled"] is False and p["next_run_at"] is None
    rs = e.client.post("/security/cloud/schedules/security/resume", headers=e.admin).json()
    assert rs["enabled"] is True and rs["next_run_at"]
    assert e.client.put("/security/cloud/schedules/security", json={"frequency": "weekly", "times": ["09:00"], "weekdays": [0, 3]}, headers=e.admin).json()["weekdays"] == [0, 3]
    ev = audit_events(e.Session, e.tid)
    for want in ("schedule.created", "schedule.changed", "schedule.paused", "schedule.resumed"):
        assert want in ev


@pytest.mark.parametrize("body,fragment", [
    ({"frequency": "hourly"}, "choose daily"),
    ({"frequency": "daily", "times": ["03:00", "04:00"]}, "minimum gap"),
    ({"frequency": "daily", "times": ["3am"]}, "24-hour"),
    ({"frequency": "weekly", "times": ["09:00"]}, "day of the week"),
    ({"frequency": "monthly", "times": ["09:00"], "month_rule": "date:40"}, "day of the month"),
    ({"frequency": "interval", "interval_hours": 1}, "minimum gap"),
])
def test_bad_schedules_are_refused_with_a_plain_message_and_nothing_saved(env, body, fragment):
    e = env()
    r = e.client.put("/security/cloud/schedules/security", json=body, headers=e.admin)
    assert r.status_code == 422 and fragment in r.json()["detail"]
    assert e.client.get("/security/cloud/schedules", headers=e.admin).json()["schedules"] == []


def test_unknown_kind_and_unknown_fields_are_refused(env):
    e = env()
    assert e.client.put("/security/cloud/schedules/disk", json=DAILY, headers=e.admin).status_code == 422
    assert e.client.put("/security/cloud/schedules/security", json={**DAILY, "tenant_id": 2}, headers=e.admin).status_code == 422
    assert e.client.post("/security/cloud/schedules/security/pause", headers=e.admin).status_code == 404
    assert e.client.post("/security/cloud/schedules/disk/pause", headers=e.admin).status_code == 404


def test_timezone_is_validated_changed_audited_and_moves_the_next_run(env):
    e = env()
    e.client.put("/security/cloud/schedules/security", json={"frequency": "daily", "times": ["03:00"]}, headers=e.admin)
    before = e.client.get("/security/cloud/schedules", headers=e.admin).json()["schedules"][0]["next_run_at"]
    assert e.client.put("/security/cloud/timezone", json={"timezone": "Nowhere/City"}, headers=e.admin).status_code == 422
    r = e.client.put("/security/cloud/timezone", json={"timezone": "Asia/Kolkata"}, headers=e.admin)
    assert r.status_code == 200 and r.json() == {"timezone": "Asia/Kolkata"}
    got = e.client.get("/security/cloud/schedules", headers=e.admin).json()
    assert got["timezone"] == "Asia/Kolkata" and got["schedules"][0]["next_run_at"] != before
    assert got["schedules"][0]["next_run_at"][11:16] == "21:30"                  # 03:00 in Kolkata
    assert "tenant.timezone_changed" in audit_events(e.Session, e.tid)


def test_runs_list_and_paging_limits(env, Session):
    e = env()
    e.client.put("/security/cloud/schedules/security", json=DAILY, headers=e.admin)
    with Session() as db:
        sid = db.scalar(select(m.ScanSchedule.id))
        for i in range(12):
            db.add(m.ScanScheduleRun(tenant_id=e.tid, schedule_id=sid, kind="security", status="ran" if i % 2 else "skipped", reason=None if i % 2 else "too_soon"))
        db.commit()
    assert len(e.client.get("/security/cloud/schedules-runs", headers=e.admin).json()) == 10
    assert len(e.client.get("/security/cloud/schedules-runs?limit=3", headers=e.admin).json()) == 3
    assert e.client.get("/security/cloud/schedules-runs?limit=500", headers=e.admin).status_code == 422


# ---- permissions
def test_employees_and_a_module_that_is_off_are_refused_everywhere(env):
    e, off = env("A"), env("B", enable=False)
    calls = [("get", "/security/cloud/schedules", None), ("put", "/security/cloud/schedules/security", DAILY),
             ("post", "/security/cloud/schedules/security/pause", None), ("post", "/security/cloud/schedules/security/resume", None),
             ("get", "/security/cloud/schedules-runs", None), ("put", "/security/cloud/timezone", {"timezone": "UTC"})]
    for verb, path, body in calls:
        kw = {"json": body} if body is not None else {}
        assert getattr(e.client, verb)(path, headers=e.emp, **kw).status_code == 403, (verb, path)         # not an admin
        assert getattr(off.client, verb)(path, headers=off.admin, **kw).status_code == 403, (verb, path)   # module off
        assert getattr(e.client, verb)(path, **kw).status_code in (401, 403, 422), (verb, path)            # no credentials


# ---- tenant isolation
def test_one_company_cannot_see_or_change_anothers_schedules_runs_or_zone(env, Session):
    a, b = env("A"), env("B")
    a.client.put("/security/cloud/schedules/security", json=DAILY, headers=a.admin)
    b.client.put("/security/cloud/schedules/security", json={"frequency": "weekly", "times": ["10:00"], "weekdays": [2]}, headers=b.admin)
    b.client.put("/security/cloud/timezone", json={"timezone": "Europe/London"}, headers=b.admin)
    with Session() as db:
        for t in (a.tid, b.tid):
            sid = db.scalar(select(m.ScanSchedule.id).where(m.ScanSchedule.tenant_id == t))
            db.add(m.ScanScheduleRun(tenant_id=t, schedule_id=sid, kind="security", status="ran"))
        db.commit()
    sa = a.client.get("/security/cloud/schedules", headers=a.admin).json()
    assert sa["timezone"] == "UTC" and [s["frequency"] for s in sa["schedules"]] == ["daily"]
    sb = b.client.get("/security/cloud/schedules", headers=b.admin).json()
    assert sb["timezone"] == "Europe/London" and [s["frequency"] for s in sb["schedules"]] == ["weekly"]
    assert len(a.client.get("/security/cloud/schedules-runs", headers=a.admin).json()) == 1
    # A's pause only affects A's row
    a.client.post("/security/cloud/schedules/security/pause", headers=a.admin)
    assert b.client.get("/security/cloud/schedules", headers=b.admin).json()["schedules"][0]["enabled"] is True
    # A cannot reach B's data even by passing ids or tenant fields
    assert a.client.put("/security/cloud/schedules/security", json={**DAILY, "tenant_id": b.tid}, headers=a.admin).status_code == 422


# ---- migration backfill
def test_migration_gives_existing_aws_companies_the_old_daily_schedule(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path}/m.db"
    monkeypatch.setenv("DATABASE_URL", url)
    cfg = Config("alembic.ini")
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0023")
    eng = create_engine(url)
    with eng.begin() as c:
        c.execute(text("INSERT INTO tenants (id, name, api_key_hash) VALUES (1, 'A', 'ha'), (2, 'B', 'hb')"))
        c.execute(text("INSERT INTO aws_connections (tenant_id, account_id, role_arn, external_id_enc, status, created_at) "
                       "VALUES (1, '123456789012', 'arn:aws:iam::123456789012:role/r', 'x', 'connected', CURRENT_TIMESTAMP)"))
    command.upgrade(cfg, "head")
    with eng.connect() as c:
        rows = c.execute(text("SELECT tenant_id, kind, frequency, times, enabled, next_run_at FROM scan_schedules ORDER BY kind")).all()
        tz = c.execute(text("SELECT timezone FROM tenants ORDER BY id")).scalars().all()
    assert [(r[0], r[1], r[2], r[3], bool(r[4]), r[5]) for r in rows] == [(1, "cost", "daily", "03:00", True, None), (1, "security", "daily", "03:00", True, None)]
    assert tz == ["UTC", "UTC"]                                       # company B has no connection and gets no schedule
    command.downgrade(cfg, "0023")


def test_migration_0025_fills_the_account_of_existing_findings_and_widens_the_key(tmp_path, monkeypatch):
    from sqlalchemy.exc import IntegrityError
    url = f"sqlite:///{tmp_path}/m25.db"
    monkeypatch.setenv("DATABASE_URL", url)
    cfg = Config("alembic.ini")
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0024")
    eng = create_engine(url)
    with eng.begin() as c:
        c.execute(text("INSERT INTO tenants (id, name, api_key_hash) VALUES (1, 'A', 'ha'), (2, 'B', 'hb')"))
        c.execute(text("INSERT INTO aws_connections (tenant_id, account_id, role_arn, external_id_enc, status, created_at) "
                       "VALUES (1, '123456789012', 'arn:aws:iam::123456789012:role/r', 'x', 'connected', CURRENT_TIMESTAMP)"))
        for t in (1, 2):
            c.execute(text("INSERT INTO watchdog_findings (tenant_id, category, check_id, resource, region, severity, status, first_seen_at, last_seen_at) "
                           f"VALUES ({t}, 'security', 'c', 'r', 'us-east-1', 'high', 'new', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"))
    command.upgrade(cfg, "head")
    with eng.connect() as c:
        refs = c.execute(text("SELECT tenant_id, provider, account_ref FROM watchdog_findings ORDER BY tenant_id")).all()
    assert [tuple(r) for r in refs] == [(1, "aws", "123456789012"), (2, "aws", "")]       # no connection: left empty
    ins = ("INSERT INTO watchdog_findings (tenant_id, provider, account_ref, category, check_id, resource, region, severity, status, first_seen_at, last_seen_at, currency) "
           "VALUES (1, :p, :a, 'security', 'c', 'r', 'us-east-1', 'high', 'new', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'USD')")
    with eng.begin() as c:
        c.execute(text(ins), {"p": "azure", "a": "sub-1"})                                # another cloud, same resource id: allowed
        c.execute(text(ins), {"p": "aws", "a": "999999999999"})                           # another account: allowed
    with pytest.raises(IntegrityError), eng.begin() as c:
        c.execute(text(ins), {"p": "azure", "a": "sub-1"})                                # the same finding twice: refused
    command.downgrade(cfg, "0024")                                                         # the old key cannot hold them
    with eng.connect() as c:
        left = c.execute(text("SELECT tenant_id, account_ref FROM watchdog_findings ORDER BY id")).all()
    assert len(left) == 2 and {r[0] for r in left} == {1, 2}                             # azure row and the duplicate are gone
    command.upgrade(cfg, "head")
