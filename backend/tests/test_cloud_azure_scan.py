import importlib.util
import io
import json
import logging
import os
import stat
from pathlib import Path

import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.cloud import azure_catalogue
from app.cloud.azure import READER, FakeAzureArm, RoleDef
from app.cloud.azure_cost import Advice, Disk, FakeAzureCostData
from app.cloud.azure_provider import AzureProvider
from app.cloud.provider import FakeProvider, build_registry
from app.security_core import notify as security_notify
from app.watchdog.catalogue import CURATED_CHECKS
from app.watchdog.scanner import AzureTarget, EcsScanRunner, ProwlerRunner, ScanError, parse_prowler
from app.watchdog.service import ScanRefused, run_scan
from tests.fake_email import FakeEmailSender

SUB1 = "11111111-1111-1111-1111-111111111111"
SUB2 = "22222222-2222-2222-2222-222222222222"
DIR = "33333333-3333-3333-3333-333333333333"
APP = "44444444-4444-4444-4444-444444444444"
SECRET = "client-secret-that-must-never-leak-0123"
CHECK = "storage_blob_public_access_level_is_disabled"
TARGET = AzureTarget(DIR, APP, SECRET, (SUB1, SUB2))


def ocsf(check, status, severity, uid, sub, region="westeurope"):
    return {"status_code": status, "severity": severity, "metadata": {"event_code": check},
            "resources": [{"uid": uid, "region": region, "data": {"details": "customer-data-here"}}],
            "cloud": {"account": {"uid": sub.upper()}, "region": region}, "status_detail": "contains customer data"}


FINDINGS = json.dumps([ocsf(CHECK, "FAIL", "High", "/storage/a", SUB1), ocsf(CHECK, "PASS", "High", "/storage/b", SUB1),
                       ocsf("network_ssh_internet_access_restricted", "FAIL", "Critical", "/nsg/1", SUB2),
                       ocsf(CHECK, "FAIL", "High", "/storage/c", "99999999-9999-9999-9999-999999999999")])


# ---------------------------------------------------------------- parsing
def test_the_subscription_of_each_finding_is_read_and_normalised():
    out = parse_prowler(FINDINGS)
    assert [(f.check_id, f.resource, f.account_ref, f.failed) for f in out][:3] == [
        (CHECK, "/storage/a", SUB1, True), (CHECK, "/storage/b", SUB1, False), ("network_ssh_internet_access_restricted", "/nsg/1", SUB2, True)]
    assert "customer-data-here" not in repr(out)


# ---------------------------------------------------------------- the target never shows its secret
def test_the_azure_target_hides_the_secret_and_is_validated():
    assert SECRET not in repr(TARGET) and SECRET not in str(TARGET) and TARGET.valid()
    for bad in (AzureTarget("x", APP, SECRET, (SUB1,)), AzureTarget(DIR, "x", SECRET, (SUB1,)), AzureTarget(DIR, APP, "", (SUB1,)),
                AzureTarget(DIR, APP, SECRET, ()), AzureTarget(DIR, APP, SECRET, ("x",)), AzureTarget(DIR, APP, SECRET, (SUB1,) * 6)):
        assert not bad.valid()


# ---------------------------------------------------------------- local Prowler
def fake_prowler(tmp_path, output=FINDINGS, exit_code=3, sleep=0):
    dump = tmp_path / "dump.json"
    exe = tmp_path / "prowler"
    exe.write_text(f"""#!{os.sys.executable}
import json, os, sys, time
time.sleep({sleep})
out = sys.argv[sys.argv.index("--output-directory") + 1]
open({str(dump)!r}, "w").write(json.dumps({{"argv": sys.argv, "env": dict(os.environ), "cwd": os.getcwd()}}))
if {output!r}:
    open(os.path.join(out, "out.ocsf.json"), "w").write({output!r})
sys.exit({exit_code})
""")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    return str(exe), dump


def test_local_prowler_for_azure_gets_only_the_app_sign_in_values_and_no_secret_on_the_command_line(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "must-not-reach-prowler")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-reach-prowler-either")
    exe, dump = fake_prowler(tmp_path)
    out = ProwlerRunner(binary=exe).run_azure(TARGET, ["a_check", "b_check"])
    seen = json.loads(dump.read_text())
    argv, env = seen["argv"], seen["env"]
    assert argv[1:4] == ["azure", "--sp-env-auth", "--no-banner"] and argv[argv.index("--subscription-ids") + 1:argv.index("--subscription-ids") + 3] == [SUB1, SUB2]
    assert argv[argv.index("--checks") + 1:] == ["a_check", "b_check"]
    assert SECRET not in " ".join(argv)                                                       # not visible in a process list
    assert env["AZURE_CLIENT_SECRET"] == SECRET and env["AZURE_TENANT_ID"] == DIR and env["AZURE_CLIENT_ID"] == APP
    assert "DATABASE_URL" not in env and "AWS_SECRET_ACCESS_KEY" not in env
    assert not Path(seen["cwd"]).exists()                                                     # the throwaway directory is gone
    assert len(out) == 4 and out[0].account_ref == SUB1


@pytest.mark.parametrize("kw,reason", [
    (dict(output=""), "runner_failed"),                      # no output file at all
    (dict(output="not json {"), "invalid_output"),
])
def test_local_prowler_failures_are_reason_codes(tmp_path, kw, reason):
    exe, _ = fake_prowler(tmp_path, **kw)
    with pytest.raises(ScanError) as e:
        ProwlerRunner(binary=exe).run_azure(TARGET, ["a_check"])
    assert e.value.reason == reason and SECRET not in str(e.value)


def test_local_prowler_missing_timeout_and_unsafe_input(tmp_path):
    with pytest.raises(ScanError) as e:
        ProwlerRunner(binary="definitely-not-installed-prowler").run_azure(TARGET, ["a_check"])
    assert e.value.reason == "runner_unavailable"
    exe, _ = fake_prowler(tmp_path, sleep=3)
    with pytest.raises(ScanError) as e:
        ProwlerRunner(binary=exe, timeout=1).run_azure(TARGET, ["a_check"])
    assert e.value.reason == "timeout"
    for bad_checks in ([], ["--output-directory"], ["a b"]):
        with pytest.raises(ScanError) as e:
            ProwlerRunner(binary=exe).run_azure(TARGET, bad_checks)
        assert e.value.reason == "runner_failed"
    with pytest.raises(ScanError):
        ProwlerRunner(binary=exe).run_azure(AzureTarget("bad", APP, SECRET, (SUB1,)), ["a_check"])


# ---------------------------------------------------------------- one Fargate task per scan, secret via the hand-off object
def ecs_rig(task_results, result_body=FINDINGS.encode(), run_fail=False, put_fail=False, version="v1"):
    import boto3
    from botocore.response import StreamingBody
    from botocore.stub import Stubber
    ecs = boto3.client("ecs", region_name="ap-south-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    s3 = boto3.client("s3", region_name="ap-south-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    se, ss = Stubber(ecs), Stubber(s3)
    if put_fail:
        ss.add_client_error("put_object", "AccessDenied", f"arn:aws:iam::1:role/x {SECRET}")
    else:
        ss.add_response("put_object", {"VersionId": version})
        if run_fail:
            se.add_client_error("run_task", "ClientException", "arn:aws:iam::111111111111:role/secret-thing is not authorized")
        else:
            se.add_response("run_task", {"tasks": [{"taskArn": "arn:aws:ecs:ap-south-1:1:task/c/abc"}], "failures": []})
            for t in task_results:
                se.add_response("describe_tasks", {"tasks": [t], "failures": []})
            if result_body is not None:                                           # the task finished: its result is read, then removed
                ss.add_response("get_object", {"Body": StreamingBody(io.BytesIO(result_body), len(result_body)), "ContentLength": len(result_body)})
                ss.add_response("delete_object", {})
        ss.add_response("delete_object", {})                                      # the input, by version
    se.activate()
    ss.activate()
    return ecs, s3, se, ss


def runner(ecs, s3):
    return EcsScanRunner("cluster", "task-def", ["subnet-1"], "sg-1", "results-bucket", ecs=ecs, s3=s3, poll_seconds=0, sleep=lambda s: None)


OK = {"taskArn": "x", "lastStatus": "STOPPED", "containers": [{"name": "scanner", "exitCode": 0}]}


def test_the_secret_goes_into_one_short_lived_object_never_into_the_task_environment():
    ecs, s3, se, ss = ecs_rig([OK])
    run_task_params, put_params, deletes = [], [], []
    ecs.meta.events.register("before-parameter-build.ecs.RunTask", lambda params, **kw: run_task_params.append(params))
    s3.meta.events.register("before-parameter-build.s3.PutObject", lambda params, **kw: put_params.append(params))
    s3.meta.events.register("before-parameter-build.s3.DeleteObject", lambda params, **kw: deletes.append(dict(params)))
    out = runner(ecs, s3).run_azure(TARGET, ["a_check"])
    assert len(out) == 4
    assert SECRET not in str(run_task_params) and DIR not in str(run_task_params) and APP not in str(run_task_params)   # only object names travel
    env = {e["name"]: e["value"] for e in run_task_params[0]["overrides"]["containerOverrides"][0]["environment"]}
    assert env["SCAN_PROVIDER"] == "azure" and env["SCAN_INPUT_KEY"].startswith("inputs/") and env["SCAN_KEY"].startswith("scans/")
    body = put_params[0]["Body"]
    assert json.loads(body.getvalue() if hasattr(body, "getvalue") else body)["client_secret"] == SECRET
    assert put_params[0]["Key"] == env["SCAN_INPUT_KEY"]
    assert any(d.get("VersionId") == "v1" and d["Key"] == env["SCAN_INPUT_KEY"] for d in deletes)       # the exact version is removed
    se.assert_no_pending_responses()
    ss.assert_no_pending_responses()


@pytest.mark.parametrize("rig_kw,reason", [
    ({"run_fail": True, "task_results": []}, "runner_unavailable"),
    ({"task_results": [{"lastStatus": "STOPPED", "containers": [{"name": "scanner", "exitCode": 1}]}], "result_body": None}, "runner_failed"),
])
def test_the_input_object_is_removed_even_when_the_task_cannot_start_or_fails(rig_kw, reason):
    ecs, s3, se, ss = ecs_rig(**rig_kw)
    deletes = []
    s3.meta.events.register("before-parameter-build.s3.DeleteObject", lambda params, **kw: deletes.append(dict(params)))
    with pytest.raises(ScanError) as e:
        runner(ecs, s3).run_azure(TARGET, ["a_check"])
    assert e.value.reason == reason and SECRET not in str(e.value) and "secret-thing" not in str(e.value)
    inputs = [d for d in deletes if d["Key"].startswith("inputs/")]
    assert len(inputs) == 1 and inputs[0]["VersionId"] == "v1"                    # that exact version, even though the scan failed


def test_a_failed_hand_off_write_starts_nothing_and_leaks_nothing():
    ecs, s3, se, ss = ecs_rig([], put_fail=True)
    with pytest.raises(ScanError) as e:
        runner(ecs, s3).run_azure(TARGET, ["a_check"])
    assert e.value.reason == "runner_unavailable" and SECRET not in str(e.value) and SECRET not in repr(e.value.__cause__)
    se.assert_no_pending_responses()


@pytest.mark.parametrize("target,checks", [(AzureTarget("x", APP, SECRET, (SUB1,)), ["a_check"]), (TARGET, []), (TARGET, ["--x"]), (TARGET, ["a b"])])
def test_ecs_runner_refuses_unsafe_azure_input_before_writing_anything(target, checks):
    ecs, s3, se, ss = ecs_rig([])
    se.deactivate()
    ss.deactivate()
    with pytest.raises(ScanError) as e:
        runner(ecs, s3).run_azure(target, checks)
    assert e.value.reason == "runner_failed"


# ---------------------------------------------------------------- the task's own entrypoint
def load_entrypoint():
    spec = importlib.util.spec_from_file_location("scanner_ep", Path(__file__).resolve().parents[2] / "infra/docker/scanner/entrypoint.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EP = load_entrypoint()
INPUT = {"directory_id": DIR, "client_id": APP, "client_secret": SECRET, "subscription_ids": [SUB1], "checks": ["a_check"]}
ENV = {"SCAN_PROVIDER": "azure", "SCAN_INPUT_KEY": "inputs/" + "a" * 32 + ".json", "SCAN_BUCKET": "results-bucket",
       "SCAN_KEY": "scans/" + "b" * 32 + ".json", "PATH": "/usr/bin", "DATABASE_URL": "must-not-reach-prowler",
       "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/x"}


class S3:
    def __init__(self, payload=INPUT, version="v7", delete_fails=False):
        self.payload, self.version, self.delete_fails, self.log, self.put = payload, version, delete_fails, [], None

    def get_object(self, Bucket, Key):
        self.log.append(("get", Key))
        body = self.payload if isinstance(self.payload, bytes) else json.dumps(self.payload).encode()
        return {"Body": io.BytesIO(body), "VersionId": self.version}

    def delete_object(self, Bucket, Key, **kw):
        self.log.append(("delete", Key, kw.get("VersionId")))
        if self.delete_fails:
            raise RuntimeError(f"denied {SECRET}")

    def put_object(self, **kw):
        self.put = kw


def entry(tmp_path, s3, env=ENV, order=None):
    seen = {}

    def run(cmd, env, check, capture_output):
        seen["cmd"], seen["env"] = cmd, env
        order and order.append("run")
        (tmp_path / "out").mkdir(exist_ok=True)
        (tmp_path / "out" / "out.ocsf.json").write_text("[]")
        return type("R", (), {"returncode": 3})()

    return EP.main(env, run=run, s3=s3, out_dir=str(tmp_path / "out")), seen


def test_the_input_is_read_then_removed_by_version_before_prowler_runs(tmp_path):
    s3 = S3()
    order = s3.log
    code, seen = entry(tmp_path, s3, order=order)
    assert code == 0
    assert [e[0] if isinstance(e, tuple) else e for e in order][:3] == ["get", "delete", "run"]        # removed BEFORE Prowler starts
    assert s3.log[0][0] == "get" and s3.log[1] == ("delete", ENV["SCAN_INPUT_KEY"], "v7")
    assert seen["cmd"][:4] == ["prowler", "azure", "--sp-env-auth", "--no-banner"] and SECRET not in " ".join(seen["cmd"])
    assert seen["env"]["AZURE_CLIENT_SECRET"] == SECRET
    assert "DATABASE_URL" not in seen["env"] and "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" not in seen["env"]
    assert s3.put["Key"] == ENV["SCAN_KEY"]


def test_a_failure_to_remove_the_input_is_reported_without_content_and_the_scan_still_runs(tmp_path, capsys):
    code, _ = entry(tmp_path, S3(delete_fails=True))
    err = capsys.readouterr().err
    assert code == 0 and "could not remove the input object" in err and SECRET not in err


@pytest.mark.parametrize("payload", [
    b"not json", {"directory_id": "x"}, {**INPUT, "client_secret": ""}, {**INPUT, "subscription_ids": []}, {**INPUT, "checks": ["--x"]},
    {**INPUT, "subscription_ids": ["../x"]}, {**INPUT, "checks": []}, [1, 2, 3],
])
def test_a_bad_input_object_is_refused_without_running_or_printing_it(tmp_path, capsys, payload):
    s3, ran = S3(payload), []
    assert EP.main(ENV, run=lambda *a, **k: ran.append(1), s3=s3, out_dir=str(tmp_path / "o")) == 2
    assert ran == [] and SECRET not in capsys.readouterr().err
    assert ("delete", ENV["SCAN_INPUT_KEY"], "v7") in s3.log                      # it is removed even when it is unusable


@pytest.mark.parametrize("env", [{**ENV, "SCAN_INPUT_KEY": "scans/" + "a" * 32 + ".json"}, {**ENV, "SCAN_INPUT_KEY": "inputs/../x"},
                                 {**ENV, "SCAN_INPUT_KEY": ""}, {**ENV, "SCAN_BUCKET": "../x"}])
def test_the_task_only_reads_objects_under_inputs(tmp_path, env):
    s3 = S3()
    assert EP.main(env, run=lambda *a, **k: None, s3=s3, out_dir=str(tmp_path / "o")) == 2
    assert s3.log == []


# ---------------------------------------------------------------- the provider, through the real scan service
class Runner:
    def __init__(self, findings=FINDINGS, fail=None):
        self.findings, self.fail, self.calls = findings, fail, []

    def run_azure(self, target, checks):
        self.calls.append((target, list(checks)))
        if self.fail:
            raise ScanError(self.fail)
        return parse_prowler(self.findings)


@pytest.fixture()
def tid(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h", plan="pro")
        db.add(t)
        db.flush()
        db.add(m.CloudConnection(tenant_id=t.id, provider="azure", tenant_ref=DIR, client_id=APP, secret_enc=crypto.encrypt(SECRET),
                                 account_refs=f"{SUB1},{SUB2}", status="pending"))
        db.commit()
        return t.id


def provider(runner=None, assignments=None, cost=None, fail=None):
    arm = FakeAzureArm(assignments=assignments or {SUB1: [READER], SUB2: [READER]}, roles={}, cost=cost or FakeAzureCostData(), fail=fail)
    runner = runner or Runner()
    return AzureProvider(lambda cfg: arm, runner), runner, arm


def findings(Session):
    with Session() as db:
        return db.scalars(select(m.WatchdogFinding).order_by(m.WatchdogFinding.id)).all()


def test_a_two_subscription_scan_attributes_each_finding_to_its_own_subscription_and_drops_strangers(Session, tid):
    prov, runner, _ = provider()
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("security",))
    assert scan.provider == "azure" and scan.status == "done" and len(new) == 2         # the unknown subscription's finding was dropped
    got = {(f.account_ref, f.check_id, f.resource, f.provider) for f in findings(Session)}
    assert got == {(SUB1, CHECK, "/storage/a", "azure"), (SUB2, "network_ssh_internet_access_restricted", "/nsg/1", "azure")}
    target, checks = runner.calls[0]
    assert target.subscription_ids == (SUB1, SUB2) and target.client_secret == SECRET and checks == azure_catalogue.SECURITY_CHECKS


def test_each_subscription_is_reconciled_on_its_own(Session, tid):
    prov, runner, _ = provider()
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("security",), enforce_interval=False)
    runner.findings = json.dumps([ocsf(CHECK, "PASS", "High", "/storage/a", SUB1)])      # SUB1's finding is now fixed; SUB2 reports nothing
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("security",), enforce_interval=False)
    st = {(f.account_ref, f.check_id): f.status for f in findings(Session)}
    assert st[(SUB1, CHECK)] == "resolved" and st[(SUB2, "network_ssh_internet_access_restricted")] == "new"


def test_security_and_cost_run_together_and_cost_findings_keep_currency_and_subscription(Session, tid):
    cost = FakeAzureCostData(disks={SUB1: [Disk("/disk/1", "uksouth")]}, vms={SUB2: [Advice("/vm/1", "", 5000, "GBP")]})
    prov, runner, _ = provider(cost=cost)
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers={"azure": prov})
    assert scan.kind == "all" and scan.status == "done"
    rows = {(f.check_id, f.account_ref, f.currency, f.est_monthly_saving_cents) for f in findings(Session) if f.category == "cost"}
    assert rows == {("azure_cost_unattached_disk", SUB1, "USD", None), ("azure_cost_underused_vm", SUB2, "GBP", 5000)}


def test_a_role_that_can_write_blocks_the_scan_and_nothing_is_run(Session, tid):
    contrib = "b24988ac-6180-42a0-ab88-20f7382dd24c"
    arm = FakeAzureArm(assignments={SUB1: [READER, contrib], SUB2: [READER]}, roles={contrib: RoleDef("Contributor", actions=("*",))})
    runner = Runner()
    with Session() as db, pytest.raises(ScanRefused) as e:
        run_scan(db, tid, None, None, providers={"azure": AzureProvider(lambda cfg: arm, runner)})
    assert e.value.reason == "role_not_ok" and runner.calls == []
    with Session() as db:
        c = db.scalar(select(m.CloudConnection))
        assert c.status == "rejected" and c.reason == "allows:*"


@pytest.mark.parametrize("fail,expect", [("timeout", "security:timeout"), ("runner_unavailable", "security:runner_unavailable")])
def test_a_scanner_failure_is_a_partial_scan_when_cost_still_worked(Session, tid, fail, expect):
    prov, runner, _ = provider(runner=Runner(fail=fail))
    with Session() as db:
        scan, _ = run_scan(db, tid, None, None, providers={"azure": prov})
    assert scan.status == "done" and scan.reason == expect


def test_both_parts_failing_is_a_failed_scan_with_codes_only(Session, tid):
    prov, runner, _ = provider(runner=Runner(fail="timeout"), cost=FakeAzureCostData(fail="azure_403:AuthorizationFailed"))
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers={"azure": prov})
    assert scan.status == "failed" and scan.reason == "security:timeout,cost:azure_403:AuthorizationFailed" and new == []


def test_the_secret_is_in_no_audit_row_no_log_and_no_scan_record(Session, tid, caplog):
    caplog.set_level(logging.DEBUG)
    prov, runner, _ = provider(runner=Runner(fail="timeout"))
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov})
        rows = db.scalars(select(m.AuditLog)).all()
        scans = db.scalars(select(m.WatchdogScan)).all()
    blob = " ".join(f"{a.actor} {a.event} {a.detail}" for a in rows) + " ".join(str(s.reason) for s in scans) + caplog.text
    assert SECRET not in blob and DIR not in blob and APP not in blob.replace("azure", "")


def test_an_azure_alert_names_azure_and_the_card_says_azure(Session, tid):
    prov, _, _ = provider(runner=Runner())
    with Session() as db:
        db.add(m.User(tenant_id=tid, email="a@x.com", name="A", is_admin=True))
        db.commit()
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("security",))
        sender = FakeEmailSender()
        security_notify.deliver_queued(db, sender)
        assert db.scalars(select(m.Ticket)).all() == []                                 # EsySecure Watch makes no helpdesk ticket
    body = " ".join(b for _, _, b in sender.sent)
    assert sender.sent and "Remote login (SSH) open to the internet" in body and "AWS" not in body


def test_the_registry_has_azure_only_when_the_runner_can_scan_it_and_aws_stays_separate():
    class Aws:
        pass
    assert set(build_registry(None, Runner(), lambda c: None)) == {"azure"}
    assert set(build_registry(None, object(), lambda c: None)) == set()            # a runner without run_azure
    assert set(build_registry(Aws(), Runner(), lambda c: None)) == {"aws", "azure"}
    assert set(build_registry(Aws(), Runner())) == {"aws"}
    assert build_registry(None, Runner(), lambda c: None)["azure"].name == "azure"
    assert FakeProvider().name == "fake"


# ---------------------------------------------------------------- the catalogue
def test_every_azure_security_check_has_a_card_and_none_can_reach_the_aws_scanner():
    assert len(azure_catalogue.SECURITY_CHECKS) >= 30
    for cid in azure_catalogue.SECURITY_CHECKS:
        c = azure_catalogue.CATALOGUE[cid]
        assert c["title"] and c["why"] and c["fix"]
        assert "guarantee" not in (c["why"] + c["fix"]).lower() and "AWS" not in c["fix"]
        assert cid not in CURATED_CHECKS
        assert cid.replace("_", "").isalnum() and cid == cid.lower() and len(cid) <= 120
    assert not any(c.startswith("entra_") for c in azure_catalogue.SECURITY_CHECKS)     # directory checks need permissions we do not ask for
    assert set(azure_catalogue.COST_CHECKS).isdisjoint(azure_catalogue.SECURITY_CHECKS)
