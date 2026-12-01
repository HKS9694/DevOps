import json
import os
import stat

import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from app.watchdog.catalogue import CATALOGUE, CURATED_CHECKS, GENERIC, card
from app.watchdog.cost import FakeCostData
from app.watchdog.scanner import ProwlerRunner, RawFinding, ScanError, parse_prowler
from app.watchdog.service import ScanRefused, run_scan, scan_all
from tests import fixtures_prowler as fx
from tests.fake_scanner import FakeScanRunner

ARN = "arn:aws:iam::123456789012:role/ro"
OK = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"}]})]
S3, ROOT, SG = "s3_bucket_level_public_access_block", "iam_root_mfa_enabled", "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"


def F(check, resource, failed=True, sev="high", region="ap-south-1"):
    return RawFinding(check, resource, region, sev, failed)


@pytest.fixture()
def world(Session):
    from app.db import Base  # noqa: F401
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h", watchdog_enabled=True)
        db.add(t)
        db.flush()
        c = m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn=ARN, external_id_enc=crypto.encrypt("ext"))
        db.add(c)
        db.commit()
        tid = t.id
    aws = FakeAwsConnector(sessions={ARN: FakeAwsSession(OK)})
    return type("W", (), {"Session": Session, "tid": tid, "aws": aws, "runner": FakeScanRunner()})


def go(w, **kw):
    with w.Session() as db:
        return run_scan(db, w.tid, w.aws, w.runner, **kw)


def findings(w):
    with w.Session() as db:
        return db.scalars(select(m.WatchdogFinding).order_by(m.WatchdogFinding.id)).all()


# ---- parsing
def test_parse_ocsf_keeps_only_pass_fail_with_known_severity():
    out = parse_prowler(fx.OCSF)
    assert [(f.check_id, f.resource, f.region, f.severity, f.failed) for f in out] == [
        (S3, "arn:aws:s3:::acme-public", "ap-south-1", "high", True),
        (S3, "arn:aws:s3:::acme-private", "ap-south-1", "high", False),
        (ROOT, "<root_account>", "us-east-1", "high", True),           # critical folds into high
    ]


def test_parse_legacy_json_and_json_lines():
    one = fx.legacy(SG, "FAIL", "high", "sg-1")
    assert parse_prowler(json.dumps([one]))[0].check_id == SG
    lines = "\n".join(json.dumps(x) for x in [one, fx.legacy(SG, "PASS", "high", "sg-2")])
    assert [f.failed for f in parse_prowler(lines)] == [True, False]


@pytest.mark.parametrize("bad", ["not json at all {", "123", '"str"'])
def test_parse_garbage_is_an_error_not_a_pass(bad):
    with pytest.raises(ScanError) as e:
        parse_prowler(bad)
    assert e.value.reason == "invalid_output"


def test_parsed_findings_carry_no_customer_data_fields():
    out = parse_prowler(fx.OCSF)
    blob = repr(out)
    assert "hunter2" not in blob and "secret-looking-detail" not in blob


def test_overlong_values_are_clipped():
    f = parse_prowler(json.dumps([fx.legacy("c" * 500, "FAIL", "low", "r" * 900)]))[0]
    assert len(f.check_id) == 120 and len(f.resource) == 300


# ---- reconcile / service
def test_scan_records_findings_audit_and_counts(world):
    world.runner.results = [F(S3, "b1"), F(ROOT, "root", region="us-east-1"), F(S3, "b2", failed=False)]
    scan, new = go(world)
    assert scan.status == "done" and scan.findings_new == 2 and scan.findings_open == 2 and len(new) == 2
    assert {(f.check_id, f.resource, f.status, f.category) for f in findings(world)} == {
        (S3, "b1", "new", "security"), (ROOT, "root", "new", "security")}
    with world.Session() as db:
        events = [a.event for a in db.scalars(select(m.AuditLog))]
    assert events.count("watchdog.finding_recorded") == 2 and "watchdog.scan_started" in events and "watchdog.scan_finished" in events


def test_runner_gets_credentials_regions_and_only_curated_checks(world):
    go(world)
    env, regions, checks = world.runner.calls[0]
    assert env["AWS_ACCESS_KEY_ID"] and regions == ["ap-south-1", "us-east-1"] and checks == CURATED_CHECKS


def test_rescan_does_not_duplicate_and_resolves_fixed_problems(world):
    world.runner.results = [F(S3, "b1"), F(S3, "b2")]
    go(world, enforce_interval=False)
    world.runner.results = [F(S3, "b1"), F(S3, "b2", failed=False)]       # b2 fixed
    scan, new = go(world, enforce_interval=False)
    assert new == [] and scan.findings_open == 1
    assert {(f.resource, f.status) for f in findings(world)} == {("b1", "new"), ("b2", "resolved")}


def test_a_check_that_did_not_report_cannot_resolve_its_findings(world):
    world.runner.results = [F(S3, "b1"), F(ROOT, "root")]
    go(world, enforce_interval=False)
    world.runner.results = [F(S3, "b1")]                                   # root check silently missing
    go(world, enforce_interval=False)
    assert {(f.check_id, f.status) for f in findings(world)} == {(S3, "new"), (ROOT, "new")}


def test_a_reappearing_problem_is_new_again_and_acknowledgement_survives_rescans(world):
    world.runner.results = [F(S3, "b1")]
    go(world, enforce_interval=False)
    with world.Session() as db:
        f = db.scalars(select(m.WatchdogFinding)).one()
        f.status, f.alerted_at = "acknowledged", m.now()
        db.commit()
    _, new = go(world, enforce_interval=False)
    assert new == [] and findings(world)[0].status == "acknowledged"
    world.runner.results = [F(S3, "b1", failed=False)]
    go(world, enforce_interval=False)
    assert findings(world)[0].status == "resolved"
    world.runner.results = [F(S3, "b1")]
    _, new = go(world, enforce_interval=False)
    assert len(new) == 1 and findings(world)[0].status == "new" and findings(world)[0].alerted_at is None


def test_security_scan_failure_alone_is_a_partial_result_and_changes_no_findings(world):
    world.runner.results = [F(S3, "b1")]
    go(world, enforce_interval=False)
    world.runner.fail = "timeout"
    scan, new = go(world, enforce_interval=False)
    assert (scan.status, scan.reason, new) == ("done", "security:timeout", [])
    assert findings(world)[0].status == "new"
    with world.Session() as db:
        assert "watchdog.scan_partial" in [a.event for a in db.scalars(select(m.AuditLog))]


def test_both_parts_failing_marks_the_scan_failed(world):
    world.runner.fail = "runner_unavailable"
    world.aws.sessions[ARN].cost = FakeCostData(fail="throttled")
    scan, new = go(world, enforce_interval=False)
    assert (scan.status, scan.reason, new) == ("failed", "security:runner_unavailable,cost:throttled", [])


def test_throttling_and_concurrency(world):
    go(world)
    with pytest.raises(ScanRefused) as e:
        go(world)
    assert e.value.reason == "too_soon"
    with world.Session() as db:
        s = db.scalars(select(m.WatchdogScan)).one()
        s.status = "running"
        db.commit()
    with pytest.raises(ScanRefused) as e:
        go(world, enforce_interval=False)
    assert e.value.reason == "already_running"
    with world.Session() as db:
        s = db.scalars(select(m.WatchdogScan)).one()
        s.started_at = m.now().replace(year=2020)                         # stale "running" row does not block forever
        db.commit()
    assert go(world, enforce_interval=False)[0].status == "done"


def test_a_role_that_became_too_powerful_blocks_the_scan(world):
    world.aws.sessions[ARN].allowed.add("iam:CreateUser")
    with pytest.raises(ScanRefused) as e:
        go(world)
    assert e.value.reason == "role_not_ok" and world.runner.calls == []
    with world.Session() as db:
        assert db.scalars(select(m.AwsConnection)).one().status == "rejected"
        assert db.scalars(select(m.WatchdogScan)).all() == []


def test_no_connection(Session, world):
    with Session() as db:
        db.query(m.AwsConnection).delete()
        db.commit()
    with pytest.raises(ScanRefused) as e:
        go(world)
    assert e.value.reason == "no_connection"


def test_scan_all_covers_enabled_tenants_and_isolates_failures(world, Session):
    with Session() as db:
        t2 = m.Tenant(name="B", api_key_hash="h2", watchdog_enabled=True)
        t3 = m.Tenant(name="C", api_key_hash="h3", watchdog_enabled=False)
        db.add_all([t2, t3])
        db.flush()
        for t, role in ((t2, "arn:aws:iam::123456789012:role/b"), (t3, "arn:aws:iam::123456789012:role/c")):
            db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn=role, external_id_enc=crypto.encrypt("e")))
        db.commit()
    world.runner.results = [F(S3, "b1")]
    with Session() as db:
        r = scan_all(db, world.aws, world.runner)
    # tenant B's role cannot be assumed by the fake: skipped (role not ok); C is switched off: not even tried
    assert r == {"tenants": 2, "scanned": 1, "skipped": 1, "failed": 0, "new_findings": 1}
    assert {f.tenant_id for f in findings(world)} == {world.tid}


def test_findings_are_stored_per_tenant(world, Session):
    world.runner.results = [F(S3, "same-bucket")]
    go(world)
    with Session() as db:
        t2 = m.Tenant(name="B", api_key_hash="h2", watchdog_enabled=True)
        db.add(t2)
        db.flush()
        db.add(m.AwsConnection(tenant_id=t2.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/b", external_id_enc=crypto.encrypt("e")))
        db.commit()
        world.aws.sessions["arn:aws:iam::123456789012:role/b"] = FakeAwsSession(OK)
        run_scan(db, t2.id, world.aws, world.runner)
    assert sorted(f.tenant_id for f in findings(world)) == sorted([world.tid, t2.id])


# ---- catalogue
def test_every_curated_check_has_a_complete_plain_card():
    for cid in CURATED_CHECKS:
        c = CATALOGUE[cid]
        assert set(c) == {"title", "why", "fix"} and all(len(v) > 15 for v in c.values()), cid
        assert not any(w in " ".join(c.values()).lower() for w in ("guarantee", "100%", "compliant", "certified")), cid
    assert card("unknown_check") == GENERIC and len(CURATED_CHECKS) >= 40
    assert "iam_avoid_root_usage" in CURATED_CHECKS


# ---- the real subprocess runner, against a stand-in "prowler" script
def fake_prowler(tmp_path, body):
    p = tmp_path / "prowler"
    p.write_text("#!/bin/bash\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_runner_runs_with_a_scrubbed_environment_and_parses_output(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///should-not-leak")
    monkeypatch.setenv("ENCRYPTION_KEY", "should-not-leak")
    dump = tmp_path / "env.txt"
    exe = fake_prowler(tmp_path, f'env > {dump}\necho "$@" > {tmp_path}/args.txt\nout=""\nwhile [ $# -gt 0 ]; do [ "$1" = "--output-directory" ] && out="$2"; shift; done\ncat > "$out/out.ocsf.json" <<\'EOF\'\n{fx.OCSF}\nEOF\nexit 3\n')
    r = ProwlerRunner(exe, timeout=20).run({"AWS_ACCESS_KEY_ID": "AKIAX", "AWS_SECRET_ACCESS_KEY": "s", "AWS_SESSION_TOKEN": "t", "DATABASE_URL": "nope"},
                                           ["ap-south-1"], ["s3_bucket_level_public_access_block"])
    assert len(r) == 3 and r[0].failed                                            # non-zero exit is normal when checks fail
    seen = dump.read_text()
    assert "AWS_ACCESS_KEY_ID=AKIAX" in seen and "should-not-leak" not in seen and "DATABASE_URL" not in seen
    args = (tmp_path / "args.txt").read_text()
    assert "--checks s3_bucket_level_public_access_block" in args and "--region ap-south-1" in args


def test_runner_failure_modes(tmp_path):
    with pytest.raises(ScanError) as e:
        ProwlerRunner("definitely-not-installed-prowler").run({}, ["us-east-1"], ["a_check"])
    assert e.value.reason == "runner_unavailable"
    crash = fake_prowler(tmp_path, "exit 1\n")
    with pytest.raises(ScanError) as e:
        ProwlerRunner(crash, timeout=20).run({}, ["us-east-1"], ["a_check"])
    assert e.value.reason == "runner_failed"
    slow = tmp_path / "slow"
    slow.mkdir()
    with pytest.raises(ScanError) as e:
        ProwlerRunner(fake_prowler(slow, "sleep 5\n"), timeout=1).run({}, ["us-east-1"], ["a_check"])
    assert e.value.reason == "timeout"
    junk = tmp_path / "junk"
    junk.mkdir()
    bad = fake_prowler(junk, 'while [ $# -gt 0 ]; do [ "$1" = "--output-directory" ] && out="$2"; shift; done\necho "garbage {" > "$out/out.json"\n')
    with pytest.raises(ScanError) as e:
        ProwlerRunner(bad, timeout=20).run({}, ["us-east-1"], ["a_check"])
    assert e.value.reason == "invalid_output"


@pytest.mark.parametrize("regions,checks", [(["us-east-1; rm -rf /"], ["a"]), (["us-east-1"], ["a b"]), (["us-east-1"], ["--output-directory"]), (["EU"], ["a"])])
def test_runner_refuses_unsafe_arguments(tmp_path, regions, checks):
    marker = tmp_path / "ran"
    exe = fake_prowler(tmp_path, f"touch {marker}\n")
    with pytest.raises(ScanError):
        ProwlerRunner(exe).run({}, regions, checks)
    assert not marker.exists()


def test_the_working_directory_is_removed_afterwards(tmp_path, monkeypatch):
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "t"))
    os.makedirs(tmp_path / "t")
    exe = fake_prowler(tmp_path, 'while [ $# -gt 0 ]; do [ "$1" = "--output-directory" ] && out="$2"; shift; done\necho "[]" > "$out/out.json"\n')
    assert ProwlerRunner(exe, timeout=20).run({}, ["us-east-1"], ["a_check"]) == []
    assert os.listdir(tmp_path / "t") == []


# ---- one Fargate task per scan (EcsScanRunner), against botocore stubs
def _ecs_rig(task_results, s3_body=None, run_fail=False, s3_fail=False):
    import boto3
    from botocore.stub import Stubber
    ecs = boto3.client("ecs", region_name="ap-south-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    s3 = boto3.client("s3", region_name="ap-south-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    se, ss = Stubber(ecs), Stubber(s3)
    arn = "arn:aws:ecs:ap-south-1:111111111111:task/c/abc"
    if run_fail:
        se.add_client_error("run_task", "ClientException", "arn:aws:iam::111111111111:role/secret-thing is not authorized")
    else:
        se.add_response("run_task", {"tasks": [{"taskArn": arn}], "failures": []})
    for t in task_results:
        se.add_response("describe_tasks", {"tasks": [t], "failures": []})
    se.activate()
    if s3_fail:
        ss.add_client_error("get_object", "NoSuchKey", "x")
    elif s3_body is not None:
        import io
        ss.add_response("get_object", {"Body": __import__("botocore.response", fromlist=["StreamingBody"]).StreamingBody(io.BytesIO(s3_body), len(s3_body)), "ContentLength": len(s3_body)})
    ss.add_response("delete_object", {})
    ss.activate()
    return ecs, s3, se, ss


def _runner(ecs, s3, **kw):
    from app.watchdog.scanner import EcsScanRunner
    return EcsScanRunner("cluster", "task-def", ["subnet-1"], "sg-1", "results-bucket", ecs=ecs, s3=s3, poll_seconds=0, sleep=lambda s: None, **kw)


STOPPED_OK = {"taskArn": "x", "lastStatus": "STOPPED", "containers": [{"name": "scanner", "exitCode": 0}]}

def _target():
    from app.watchdog.scanner import ScanTarget
    return ScanTarget("arn:aws:iam::123456789012:role/it-helpdesk-ro", "ext-id-very-long-0123456789")


def test_ecs_runner_starts_one_task_reads_the_result_and_deletes_it():
    ecs, s3, se, ss = _ecs_rig([{"lastStatus": "RUNNING"}, STOPPED_OK], s3_body=fx.OCSF.encode())
    out = _runner(ecs, s3).run({}, ["ap-south-1"], ["s3_bucket_level_public_access_block"], _target())
    assert len(out) == 3 and out[0].failed
    se.assert_no_pending_responses()
    ss.assert_no_pending_responses()                        # the hand-off object was deleted


def test_ecs_runner_sends_the_role_but_never_credentials_and_hides_the_external_id():
    from app.watchdog.scanner import ScanTarget
    t = _target()
    assert "ext-id" not in repr(t) and isinstance(t, ScanTarget)
    ecs, s3, se, ss = _ecs_rig([STOPPED_OK], s3_body=b"[]")
    calls = []
    ecs.meta.events.register("before-parameter-build.ecs.RunTask", lambda params, **kw: calls.append(params))
    _runner(ecs, s3).run({"AWS_ACCESS_KEY_ID": "AKIASHOULDNOTBESENT", "AWS_SECRET_ACCESS_KEY": "no"}, ["ap-south-1"], ["a_check"], t)
    blob = str(calls)
    assert "AKIASHOULDNOTBESENT" not in blob and "SCAN_ROLE_ARN" in blob and "assignPublicIp': 'DISABLED'" in blob
    assert "SCAN_BUCKET" in blob and "scans/" in blob


@pytest.mark.parametrize("kw", [
    {"target": None}, {"regions": ["us-east-1; rm"]}, {"checks": ["a b"]}, {"checks": ["--x"]},
])
def test_ecs_runner_refuses_unsafe_input_before_starting_anything(kw):
    ecs, s3, se, ss = _ecs_rig([])
    se.deactivate()
    ss.deactivate()
    args = {"regions": ["ap-south-1"], "checks": ["a_check"], "target": _target(), **kw}
    with pytest.raises(ScanError) as e:
        _runner(ecs, s3).run({}, args["regions"], args["checks"], args["target"])
    assert e.value.reason == "runner_failed"
    from app.watchdog.scanner import ScanTarget
    with pytest.raises(ScanError) as e2:                 # refused up front, not because an AWS call happened to fail
        _runner(ecs, s3).run({}, ["ap-south-1"], ["a_check"], ScanTarget("arn:aws:iam::1:user/x", "ext-id-very-long-0123456789"))
    assert e2.value.reason == "runner_failed"


def test_task_failure_timeout_and_api_errors_are_reason_codes_without_aws_text():
    bad = {"lastStatus": "STOPPED", "containers": [{"name": "scanner", "exitCode": 1}]}
    ecs, s3, *_ = _ecs_rig([bad], s3_body=fx.OCSF.encode())     # a result file exists, but the task failed: still an error
    with pytest.raises(ScanError) as e:
        _runner(ecs, s3).run({}, ["ap-south-1"], ["a_check"], _target())
    assert e.value.reason == "runner_failed"
    ecs, s3, *_ = _ecs_rig([], run_fail=True)
    with pytest.raises(ScanError) as e:
        _runner(ecs, s3).run({}, ["ap-south-1"], ["a_check"], _target())
    assert e.value.reason == "runner_unavailable" and "secret-thing" not in repr(e.value)


def test_a_task_that_never_stops_is_stopped_and_reported_as_a_timeout():
    import boto3
    from botocore.stub import Stubber
    ecs = boto3.client("ecs", region_name="ap-south-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    se = Stubber(ecs)
    se.add_response("run_task", {"tasks": [{"taskArn": "arn:aws:ecs:ap-south-1:111111111111:task/c/abc"}], "failures": []})
    for _ in range(3):          # t=0 and t=60 are still inside the 100 s limit; t=120 is past it
        se.add_response("describe_tasks", {"tasks": [{"lastStatus": "RUNNING"}], "failures": []})
    se.add_response("stop_task", {})
    se.activate()
    t = [0.0]
    from app.watchdog.scanner import EcsScanRunner
    r = EcsScanRunner("c", "t", ["s"], "sg", "b", ecs=ecs, s3=object(), poll_seconds=0, timeout_seconds=100,
                      sleep=lambda s: t.__setitem__(0, t[0] + 60), clock=lambda: t[0])
    with pytest.raises(ScanError) as e:
        r.run({}, ["ap-south-1"], ["a_check"], _target())
    assert e.value.reason == "timeout"
    se.assert_no_pending_responses()


def test_a_missing_result_or_garbage_result_is_an_error_not_a_pass():
    ecs, s3, *_ = _ecs_rig([STOPPED_OK], s3_fail=True)
    with pytest.raises(ScanError) as e:
        _runner(ecs, s3).run({}, ["ap-south-1"], ["a_check"], _target())
    assert e.value.reason == "runner_failed"
    ecs, s3, *_ = _ecs_rig([STOPPED_OK], s3_body=b"not json {")
    with pytest.raises(ScanError) as e:
        _runner(ecs, s3).run({}, ["ap-south-1"], ["a_check"], _target())
    assert e.value.reason == "invalid_output"


def test_the_service_hands_the_runner_the_role_and_external_id(world):
    go(world, enforce_interval=False)
    t = world.runner.targets[-1]
    assert t.role_arn == ARN and t.external_id == "ext" and "ext" not in repr(t).replace("ext-", "")


def test_runner_selection_follows_the_environment(monkeypatch):
    from app import deps
    from app.watchdog.scanner import EcsScanRunner, ProwlerRunner
    monkeypatch.delenv("WATCHDOG_ECS_CLUSTER", raising=False)
    assert isinstance(deps.get_scan_runner(), ProwlerRunner)
    for k, v in {"WATCHDOG_ECS_CLUSTER": "c", "WATCHDOG_SCANNER_TASK": "t", "WATCHDOG_SCANNER_SUBNETS": "subnet-1,subnet-2",
                 "WATCHDOG_SCANNER_SECURITY_GROUP": "sg-1", "WATCHDOG_RESULTS_BUCKET": "b"}.items():
        monkeypatch.setenv(k, v)
    assert isinstance(deps.get_scan_runner(), EcsScanRunner)
