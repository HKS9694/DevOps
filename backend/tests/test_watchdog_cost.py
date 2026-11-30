import boto3
import pytest
from botocore.stub import Stubber
from sqlalchemy import select

from app import crypto
from app import models as m
from app.watchdog.aws import AwsError, FakeAwsConnector, FakeAwsSession, PolicyDoc
from app.watchdog.catalogue import card
from app.watchdog.cost import CHECKS, BotoCostData, FakeCostData, Instance, Volume, cost_findings
from app.watchdog.service import run_scan
from tests.fake_scanner import FakeScanRunner

ARN = "arn:aws:iam::123456789012:role/ro"
OK = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "ce:GetCostAndUsage", "cloudwatch:GetMetricStatistics"], "Resource": "*"}]})]


def by(raw):
    return {(f.check_id, f.resource): f for f in raw}


def test_unattached_volumes_and_idle_ips_with_rough_savings():
    d = FakeCostData(volumes={"us-east-1": [Volume("vol-1", 100, "gp3"), Volume("vol-2", 10, "weird")]}, ips={"us-east-1": ["eipalloc-1"]})
    raw, ran = cost_findings(d, ["us-east-1", "ap-south-1"])
    f = by(raw)
    assert f[("cost_unattached_ebs_volume", "vol-1")].saving_cents == 800 and f[("cost_unattached_ebs_volume", "vol-2")].saving_cents == 100
    assert f[("cost_unassociated_elastic_ip", "eipalloc-1")].saving_cents == 365 and all(x.category == "cost" and x.failed for x in raw)
    assert ran == set(CHECKS)


def test_idle_instances_need_enough_low_cpu_data():
    d = FakeCostData(instances={"us-east-1": [Instance("i-idle", "m5.large"), Instance("i-busy", "m5.large"), Instance("i-new", "t3.micro"), Instance("i-none", "t3.micro")]},
                     cpu={"i-idle": (1.2, 14), "i-busy": (40.0, 14), "i-new": (0.5, 2)})
    assert list(by(cost_findings(d, ["us-east-1"])[0])) == [("cost_idle_ec2_instance", "i-idle")]


def test_bill_jumps_use_the_last_two_complete_months_and_both_thresholds():
    d = FakeCostData(bills={"2026-10": {"EC2": 1000.0, "S3": 50.0, "Lambda": 0.0, "RDS": 2000.0, "Tiny": 1.0},
                            "2026-11": {"EC2": 1800.0, "S3": 120.0, "Lambda": 300.0, "RDS": 2100.0, "Tiny": 20.0}})
    f = by(cost_findings(d, [])[0])
    assert set(f) == {("cost_bill_jump", "EC2"), ("cost_bill_jump", "Lambda")}      # S3 +70 and Tiny +19 are under $100; RDS +5% is under 50%
    assert f[("cost_bill_jump", "EC2")].saving_cents == 80000 and f[("cost_bill_jump", "EC2")].severity == "medium"


def test_bill_thresholds_are_configurable(monkeypatch):
    monkeypatch.setenv("WATCHDOG_BILL_JUMP_MIN_USD", "10")
    monkeypatch.setenv("WATCHDOG_BILL_JUMP_PCT", "10")
    d = FakeCostData(bills={"a": {"RDS": 100.0}, "b": {"RDS": 115.0}})
    assert ("cost_bill_jump", "RDS") in by(cost_findings(d, [])[0])
    monkeypatch.setenv("WATCHDOG_BILL_JUMP_PCT", "garbage")
    assert cost_findings(d, [])[0] == []                                              # falls back to the default 50%


def test_a_single_month_of_history_reports_no_jump():
    assert cost_findings(FakeCostData(bills={"2026-11": {"EC2": 9999.0}}), [])[0] == []


def test_an_error_aborts_the_whole_pass_instead_of_reporting_partial_data():
    with pytest.raises(AwsError) as e:
        cost_findings(FakeCostData(fail="access_denied"), ["us-east-1"])
    assert e.value.reason == "access_denied"


def test_cost_calls_are_bounded():
    d = FakeCostData(instances={"r": [Instance(f"i-{n}", "t") for n in range(500)]})
    cost_findings(d, ["r"])
    assert d.calls.count("cpu") == 200 and d.calls.count("ce") == 1


# ---- the boto3 implementation (botocore stubber, no network)
def client(service, stub):
    c = boto3.client(service, region_name="us-east-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    st = Stubber(c)
    stub(st)
    st.activate()
    return c


def test_boto_cost_data_end_to_end_with_stubs():
    def ec2(st):
        st.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-9", "Size": 50, "VolumeType": "gp3"}]}, {"Filters": [{"Name": "status", "Values": ["available"]}]})
        st.add_response("describe_addresses", {"Addresses": [{"AllocationId": "a1"}, {"AllocationId": "a2", "AssociationId": "x"}, {"PublicIp": "1.1.1.1"}]})
        st.add_response("describe_instances", {"Reservations": [{"Instances": [{"InstanceId": "i-1", "InstanceType": "t3.micro"}]}]}, {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})

    def cw(st):
        st.add_response("get_metric_statistics", {"Datapoints": [{"Average": 2.0}, {"Average": 4.0}]})

    def ce(st):
        st.add_response("get_cost_and_usage", {"ResultsByTime": [
            {"TimePeriod": {"Start": "2026-10-01", "End": "2026-11-01"}, "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "10.5", "Unit": "USD"}}}]},
            {"TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"}, "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "20", "Unit": "USD"}}}]}]})
    stubs = {"ec2": ec2, "cloudwatch": cw, "ce": ce}
    made = {}

    def make(service, region=None):
        made.setdefault(service, client(service, stubs[service]))
        return made[service]
    d = BotoCostData(make)
    assert d.unattached_volumes("us-east-1") == [Volume("vol-9", 50, "gp3")]
    assert d.unassociated_ips("us-east-1") == ["a1"]
    assert d.running_instances("us-east-1") == [Instance("i-1", "t3.micro")]
    assert d.avg_cpu("us-east-1", "i-1", 14) == (3.0, 2)
    assert d.monthly_cost_by_service(2) == {"2026-10": {"EC2": 10.5}, "2026-11": {"EC2": 20.0}}


def test_boto_cost_errors_are_reason_codes():
    def ce(st):
        st.add_client_error("get_cost_and_usage", "AccessDeniedException", "User: arn:aws:sts::999:x not authorized, account 123456789012")
    d = BotoCostData(lambda s, r=None: client("ce", ce))
    with pytest.raises(AwsError) as e:
        d.monthly_cost_by_service(2)
    assert e.value.reason == "access_denied" and "999" not in repr(e.value)


# ---- through the scan service
@pytest.fixture()
def world(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h", watchdog_enabled=True)
        db.add(t)
        db.flush()
        db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn=ARN, external_id_enc=crypto.encrypt("ext")))
        db.commit()
        tid = t.id
    sess = FakeAwsSession(OK, cost=FakeCostData(volumes={"us-east-1": [Volume("vol-1", 100, "gp3")]}))
    return type("W", (), {"Session": Session, "tid": tid, "aws": FakeAwsConnector(sessions={ARN: sess}), "sess": sess, "runner": FakeScanRunner()})


def go(w):
    with w.Session() as db:
        return run_scan(db, w.tid, w.aws, w.runner, enforce_interval=False)


def rows(w):
    with w.Session() as db:
        return db.scalars(select(m.WatchdogFinding)).all()


def test_scan_stores_cost_findings_with_category_and_estimate(world):
    scan, new = go(world)
    (f,) = rows(world)
    assert (f.category, f.check_id, f.resource, f.est_monthly_saving_cents, f.severity) == ("cost", "cost_unattached_ebs_volume", "vol-1", 800, "low")
    assert scan.findings_new == 1 and scan.status == "done" and scan.reason is None


def test_deleting_the_volume_resolves_the_finding_but_a_failed_cost_pass_does_not(world):
    go(world)
    world.sess.cost.fail = "throttled"
    scan, _ = go(world)
    assert scan.reason == "cost:throttled" and rows(world)[0].status == "new"          # unknown is not fixed
    world.sess.cost.fail = None
    world.sess.cost.volumes = {}
    go(world)
    assert rows(world)[0].status == "resolved"


def test_cost_and_security_findings_do_not_resolve_each_other(world):
    from app.watchdog.scanner import RawFinding
    world.runner.results = [RawFinding("s3_bucket_level_public_access_block", "b1", "us-east-1", "high", True)]
    go(world)
    world.sess.cost.volumes = {}
    go(world)
    assert {(f.category, f.status) for f in rows(world)} == {("security", "new"), ("cost", "resolved")}


def test_cost_cards_exist_and_say_estimates_are_rough():
    for cid in CHECKS:
        c = card(cid)
        assert c["title"] != card("nope")["title"], cid
    assert "estimate" in card("cost_unattached_ebs_volume")["why"].lower()


def test_cost_checks_use_only_read_named_actions():
    # the role check must keep passing for a role that only has what cost checks need
    from app.watchdog.roles import check_read_only
    assert check_read_only(FakeAwsSession(OK)).ok
