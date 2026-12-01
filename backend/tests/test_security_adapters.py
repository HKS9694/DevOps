import json

from sqlalchemy import select

from app import jobs
from app import models as m
from app.security_core import adapters
from app.security_core import findings as F
from tests.test_leaks_scan import ADOBE, SPAM, env  # noqa: F401  (fixture)
from tests.test_watchdog_scan import ARN, go, world  # noqa: F401  (fixture)
from tests.test_watchdog_scan import F as raw


def shared(db, **where):
    q = select(m.SecurityFinding).order_by(m.SecurityFinding.id)
    for k, v in where.items():
        q = q.where(getattr(m.SecurityFinding, k) == v)
    return db.scalars(q).all()


# ---------------------------------------------------------------- leaks
def test_a_scan_publishes_exposures_to_the_shared_layer_and_records_the_scan_and_assets(env):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE, SPAM]
    env.scan()
    with env.Session() as db:
        fs = shared(db, module="leaks")
        assert {(f.severity, f.status, f.source_table) for f in fs} == {("high", "open", "exposures"), ("low", "open", "exposures")}
        adobe = next(f for f in fs if "Adobe" in f.title)
        assert env.jane in adobe.title and "Passwords" in adobe.why and adobe.fix_action == "password_reset"
        assert next(f for f in fs if "SpamList" in f.title).fix_action is None              # nothing to reset for an email-only breach
        scan = db.scalars(select(m.SecurityScan)).one()
        assert (scan.module, scan.status, scan.findings_new, scan.findings_open) == ("leaks", "done", 2, 2)
        assert [(a.type, a.value, a.status) for a in db.scalars(select(m.VerifiedAsset))] == [("domain", env.domain, "verified")]


def test_a_second_scan_creates_no_duplicates_and_a_fixed_exposure_stays_fixed(env):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    with env.Session() as db:
        F.set_status(db, env.tid, shared(db)[0].id, "fixed", "admin@a.com")
        db.commit()
    env.scan()
    with env.Session() as db:
        assert [(f.status) for f in shared(db)] == ["fixed"]                                 # not reopened by a re-sync
    env.src.by_email[env.jane] = [ADOBE, SPAM]
    env.scan()
    with env.Session() as db:
        assert sorted(f.status for f in shared(db)) == ["fixed", "open"]                      # only the NEW exposure is new


def test_acknowledging_an_exposure_carries_over_to_the_shared_finding(env):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    eid = env.rows(m.Exposure)[0].id
    assert env.client.post(f"/security/exposures/{eid}/acknowledge", headers=env.admin).status_code == 200
    with env.Session() as db:
        assert shared(db)[0].status == "acknowledged"


def test_a_failed_source_run_is_recorded_as_a_failed_scan(env):  # noqa: F811
    env.src.fail = "auth"
    env.scan()
    with env.Session() as db:
        s = db.scalars(select(m.SecurityScan)).one()
        assert (s.status, s.reason, s.findings_new) == ("failed", "auth", 0) and shared(db) == []


def test_exposures_of_one_tenant_never_become_findings_of_another(env, client, Session):  # noqa: F811
    from tests.test_leaks_scan import Env
    other = Env(client, Session, "B", domain="other.example.net")
    other.verify()
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    with Session() as db:
        assert {f.tenant_id for f in shared(db)} == {env.tid} and shared(db, tenant_id=other.tid) == []


# ---------------------------------------------------------------- cloud
def test_cloud_findings_are_mirrored_with_the_plain_language_card(world):  # noqa: F811
    world.runner.results = [raw("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "sg-1")]
    go(world)
    with world.Session() as db:
        fs = shared(db, module="cloud")
        assert len(fs) == 1 and fs[0].status == "open"
        ssh = next(f for f in fs if "sg-1" in f.title)
        assert ssh.severity == "high" and "Remote login" in ssh.title and ssh.why and ssh.fix and ssh.source_table == "watchdog_findings"
        scan = shared_scans(db, "cloud")[0]
        assert scan.status == "done" and scan.findings_new == len(fs)


def shared_scans(db, module):
    return db.scalars(select(m.SecurityScan).where(m.SecurityScan.module == module).order_by(m.SecurityScan.id.desc())).all()


def test_a_cloud_problem_that_is_fixed_then_returns_is_reopened(world):  # noqa: F811
    key = "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
    world.runner.results = [raw(key, "sg-1")]
    go(world, enforce_interval=False)
    world.runner.results = [raw(key, "sg-1", failed=False)]
    go(world, enforce_interval=False)
    with world.Session() as db:
        ssh = next(f for f in shared(db, module="cloud") if "sg-1" in f.title)
        assert ssh.status == "fixed"
    world.runner.results = [raw(key, "sg-1")]
    go(world, enforce_interval=False)
    with world.Session() as db:
        assert next(f for f in shared(db, module="cloud") if "sg-1" in f.title).status == "open"


def test_acknowledged_cloud_findings_carry_over_and_resync_does_not_reopen_manual_fixes(world):  # noqa: F811
    world.runner.results = [raw("s3_bucket_default_encryption", "b1", sev="low")]
    go(world)
    with world.Session() as db:
        w = db.scalars(select(m.WatchdogFinding).where(m.WatchdogFinding.check_id == "s3_bucket_default_encryption")).one()
        w.status = "acknowledged"
        adapters.sync_watchdog(db, world.tid, reopen=False)
        f = next(x for x in shared(db, module="cloud") if "b1" in x.title)
        assert f.status == "acknowledged"
        F.set_status(db, world.tid, f.id, "fixed", "admin@a.com")
        adapters.sync_watchdog(db, world.tid, reopen=False)
        assert f.status == "fixed"                                                           # the backfill does not undo a person's decision


def test_a_failed_cloud_scan_is_recorded(world):  # noqa: F811
    from app.watchdog.cost import FakeCostData
    world.runner.fail = "runner_unavailable"
    world.aws.sessions[ARN].cost = FakeCostData(fail="throttled")
    go(world, enforce_interval=False)
    with world.Session() as db:
        s = shared_scans(db, "cloud")[0]
        assert s.status == "failed" and "security:runner_unavailable" in s.reason


# ---------------------------------------------------------------- assets
def test_assets_mirror_domains_and_aws_accounts_and_follow_removal(Session):
    from app import crypto
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h")
        db.add(t)
        db.flush()
        db.add_all([m.VerifiedDomain(tenant_id=t.id, domain="a.example.com", token="x", status="verified"),
                    m.VerifiedDomain(tenant_id=t.id, domain="b.example.com", token="y", status="pending"),
                    m.VerifiedDomain(tenant_id=t.id, domain="c.example.com", token="z", status="unverified"),
                    m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/x",
                                    external_id_enc=crypto.encrypt("e"), status="rejected")])
        db.commit()
        adapters.sync_assets(db, t.id)
        db.commit()
        got = {(a.type, a.value): a.status for a in db.scalars(select(m.VerifiedAsset))}
        assert got == {("domain", "a.example.com"): "verified", ("domain", "c.example.com"): "unverified", ("aws_account", "123456789012"): "unverified"}
        db.query(m.AwsConnection).delete()
        db.query(m.VerifiedDomain).filter_by(domain="a.example.com").delete()
        adapters.sync_assets(db, t.id)
        db.commit()
        assert {(a.type, a.value) for a in db.scalars(select(m.VerifiedAsset))} == {("domain", "c.example.com")}


def test_adding_and_removing_a_domain_through_the_api_keeps_assets_in_step(env, client):  # noqa: F811
    with env.Session() as db:
        db.query(m.VerifiedAsset).delete()
        db.commit()
    env.scan()                                                        # a scan mirrors the verified domain
    with env.Session() as db:
        assert [a.value for a in db.scalars(select(m.VerifiedAsset))] == [env.domain]
    did = env.rows(m.VerifiedDomain)[0].id
    assert client.delete(f"/security/domains/{did}", headers=env.admin).status_code == 200
    with env.Session() as db:
        assert db.scalars(select(m.VerifiedAsset)).all() == []


def test_asset_sync_is_tenant_scoped(Session):
    with Session() as db:
        a, b = m.Tenant(name="A", api_key_hash="h1"), m.Tenant(name="B", api_key_hash="h2")
        db.add_all([a, b])
        db.flush()
        db.add_all([m.VerifiedDomain(tenant_id=a.id, domain="a.example.com", token="x", status="verified"),
                    m.VerifiedDomain(tenant_id=b.id, domain="b.example.com", token="y", status="verified")])
        db.commit()
        adapters.sync_assets(db, a.id)
        db.commit()
        assert [(x.tenant_id, x.value) for x in db.scalars(select(m.VerifiedAsset))] == [(a.id, "a.example.com")]


# ---------------------------------------------------------------- backfill
def test_backfill_fills_the_shared_layer_from_old_data_and_is_idempotent(env):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    with env.Session() as db:
        db.query(m.SecurityAlert).delete()
        db.query(m.SecurityFinding).delete()                        # as if the data pre-dates the shared layer
        db.query(m.VerifiedAsset).delete()
        db.commit()
        assert adapters.backfill(db, env.tid) == {"leaks_new": 1, "cloud_new": 0}
        db.commit()
        again = adapters.backfill(db, env.tid)
        db.commit()
        assert again == {"leaks_new": 0, "cloud_new": 0} and len(shared(db)) == 1 and len(db.scalars(select(m.VerifiedAsset)).all()) == 1


def test_backfill_job_runs_every_tenant_and_one_failure_does_not_block_the_rest(env, monkeypatch, capsys):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    with env.Session() as db:
        db.query(m.SecurityAlert).delete()
        db.query(m.SecurityFinding).delete()
        db.add(m.Tenant(name="Broken", api_key_hash="hb"))
        db.commit()
    monkeypatch.setattr(jobs, "SessionLocal", env.Session)
    real = adapters.backfill
    monkeypatch.setattr(adapters, "backfill", lambda db, tid: (_ for _ in ()).throw(RuntimeError("boom")) if tid != env.tid else real(db, tid))
    assert jobs.main(["security-backfill"]) == 0
    out = capsys.readouterr().out
    assert "'failed'" in out and "leaks_new" in out
    with env.Session() as db:
        assert len(shared(db, tenant_id=env.tid)) == 1


def test_exposure_findings_carry_no_secret_material(env):  # noqa: F811
    env.src.by_email[env.jane] = [ADOBE]
    env.scan()
    with env.Session() as db:
        blob = json.dumps([vars(f) | {"first_seen": "", "last_seen": "", "status_changed_at": "", "alerted_at": "", "_sa_instance_state": ""} for f in shared(db)])
        blob += " ".join(f"{a.event} {a.detail}" for a in db.scalars(select(m.AuditLog)))
    for secret in ("hunter2", "5f4dcc3b", "tok-123"):
        assert secret not in blob
