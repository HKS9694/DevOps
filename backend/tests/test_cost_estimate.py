import boto3
import pytest
from botocore.stub import Stubber
from sqlalchemy import select

from app import crypto
from app import models as m
from app.watchdog import estimate_store as store
from app.watchdog.aws import AwsError, FakeAwsConnector, FakeAwsSession, PolicyDoc
from app.watchdog.cost import AddressInv, BotoCostData, FakeCostData, InstanceInv, VolumeInv
from app.watchdog.estimate import Estimate, Line, estimate_region
from app.watchdog.prices import PriceBook, load_book
from app.watchdog.service import run_scan
from tests.conftest import hdr, make_tenant, tenant_id_of
from tests.fake_scanner import FakeScanRunner

ARN = "arn:aws:iam::123456789012:role/ro"
OK = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "ce:GetCostAndUsage"], "Resource": "*"}]})]


def book(**usd):
    from app.watchdog.prices import Price
    return PriceBook({("r1", k): Price("r1", k, "x", v) for k, v in usd.items()}, "2026-12-01")


# ---- the maths
def test_servers_disks_and_addresses_are_priced_from_the_list():
    b = book(**{"ec2:m5.large:linux": 0.1, "ebs:gp3": 0.08, "ebs:gp2": 0.10, "eip:address": 0.005})
    lines = estimate_region(
        "r1",
        [InstanceInv("i-1", "m5.large", "running"), InstanceInv("i-2", "m5.large", "running"), InstanceInv("i-3", "m5.large", "stopped"), InstanceInv("i-4", "m5.large", "pending")],
        [VolumeInv("v-1", 100, "gp3", True), VolumeInv("v-2", 50, "gp3", False), VolumeInv("v-3", 20, "gp2", True)],
        [AddressInv("a-1", True), AddressInv("a-2", False)], b)
    by = {(ln.service, ln.basis.split(":")[0] if ln.service.startswith("Amazon") else ""): ln for ln in lines}
    ec2 = by[("Amazon EC2 (running servers)", "m5.large")]
    assert ec2.count == 2 and ec2.monthly_usd == round(2 * 0.1 * 730, 2) == 146.0           # the stopped and the starting server are not counted
    assert ec2.items == ("i-1", "i-2")
    gp3 = by[("Amazon EBS (disks)", "gp3")]
    assert gp3.count == 2 and gp3.monthly_usd == 12.0 and "150 GB" in gp3.basis and "1 not attached" in gp3.basis      # a stopped server still pays for its disks
    assert by[("Amazon EBS (disks)", "gp2")].monthly_usd == 2.0
    eip = [ln for ln in lines if ln.service == "Elastic IP addresses"][0]
    assert eip.count == 2 and eip.monthly_usd == round(2 * 0.005 * 730, 2) == 7.3
    est = Estimate(lines=lines)
    assert est.total == round(146 + 12 + 2 + 7.3, 2) and est.unknown == 0


def test_an_unknown_price_is_unknown_never_zero():
    lines = estimate_region("r1", [InstanceInv("i-1", "x9.mega", "running")], [VolumeInv("v-1", 10, "gp9", True)], [AddressInv("a", False)], book())
    assert [ln.monthly_usd for ln in lines] == [None, None, None]
    assert all("not in our list yet" in ln.basis for ln in lines)
    est = Estimate(lines=lines + [Line("x", "r1", 1, 5.0, "b")])
    assert est.total == 5.0 and est.unknown == 3                                              # unknown lines are counted, not added as zero


def test_nothing_running_is_an_empty_estimate():
    assert estimate_region("r1", [], [], [], book()) == []
    assert Estimate().total == 0.0


def test_item_ids_are_capped_and_the_biggest_disks_come_first():
    vols = [VolumeInv(f"v-{n}", n + 1, "gp3", True) for n in range(20)]
    (ln,) = estimate_region("r1", [], vols, [], book(**{"ebs:gp3": 0.1}))
    assert ln.count == 20 and ln.items == ("v-19", "v-18", "v-17", "v-16", "v-15")


# ---- the boto3 inventory (botocore stubber, no network)
def client(service, stub):
    c = boto3.client(service, region_name="us-east-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    st = Stubber(c)
    stub(st)
    st.activate()
    return c


def test_boto_inventory_reads_all_states_and_never_writes():
    def ec2(st):
        st.add_response("describe_instances", {"Reservations": [{"Instances": [{"InstanceId": "i-1", "InstanceType": "t3.micro", "State": {"Name": "running"}},
                                                                                {"InstanceId": "i-2", "InstanceType": "t3.micro", "State": {"Name": "stopped"}}]}]},
                        {"Filters": [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]})
        st.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Size": 8, "VolumeType": "gp3", "State": "in-use"},
                                                           {"VolumeId": "vol-2", "Size": 9, "State": "available"}]})
        st.add_response("describe_addresses", {"Addresses": [{"AllocationId": "a1"}, {"AllocationId": "a2", "AssociationId": "x"}, {"PublicIp": "1.1.1.1"}]})
    made = {}
    d = BotoCostData(lambda s, r=None: made.setdefault(s, client(s, ec2)))
    assert d.all_instances("us-east-1") == [InstanceInv("i-1", "t3.micro", "running"), InstanceInv("i-2", "t3.micro", "stopped")]
    assert d.all_volumes("us-east-1") == [VolumeInv("vol-1", 8, "gp3", True), VolumeInv("vol-2", 9, "gp2", False)]
    assert d.all_addresses("us-east-1") == [AddressInv("a1", False), AddressInv("a2", True)]


def test_boto_inventory_errors_are_codes():
    def ec2(st):
        st.add_client_error("describe_volumes", "UnauthorizedOperation", "not authorized for account 123456789012")
    with pytest.raises(AwsError) as e:
        BotoCostData(lambda s, r=None: client("ec2", ec2)).all_volumes("us-east-1")
    assert "123456789012" not in repr(e.value)


# ---- through the scan service
@pytest.fixture()
def world(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h", watchdog_enabled=True)
        db.add(t)
        db.flush()
        db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn=ARN, external_id_enc=crypto.encrypt("ext"), regions="us-east-1"))
        db.commit()
        tid = t.id
    cost = FakeCostData(inv_instances={"us-east-1": [InstanceInv("i-1", "m5.large", "running")]}, inv_volumes={"us-east-1": [VolumeInv("v-1", 100, "gp3", True)]},
                        inv_addresses={"us-east-1": [AddressInv("a-1", False)]})
    sess = FakeAwsSession(OK, cost=cost)
    return type("W", (), {"Session": Session, "tid": tid, "aws": FakeAwsConnector(sessions={ARN: sess}), "cost": cost, "runner": FakeScanRunner()})


def go(w, **kw):
    with w.Session() as db:
        return run_scan(db, w.tid, w.aws, w.runner, enforce_interval=False, **kw)


def snaps(w):
    with w.Session() as db:
        return [(s, [(ln.service, ln.monthly_usd) for ln in db.scalars(select(m.CostLine).where(m.CostLine.snapshot_id == s.id).order_by(m.CostLine.id))])
                for s in db.scalars(select(m.CostSnapshot).order_by(m.CostSnapshot.id))]


def test_a_cost_scan_saves_the_estimate_from_the_seed_prices(world):
    go(world)
    (s, lines), = snaps(world)
    assert (s.tenant_id, s.provider, s.account_ref, s.estimate_total, s.unknown_lines, s.reason) == (world.tid, "aws", "123456789012", 0.0 + 70.08 + 8.0 + 3.65, 0, None)
    assert lines == [("Amazon EC2 (running servers)", 70.08), ("Amazon EBS (disks)", 8.0), ("Elastic IP addresses", 3.65)]
    assert s.price_date == "2026-12-01"
    with world.Session() as db:
        assert any(a.event == "watchdog.estimate_saved" and a.tenant_id == world.tid for a in db.scalars(select(m.AuditLog)))


def test_refreshed_prices_beat_the_seed(world):
    from app.watchdog.prices import FakePriceSource, Price, refresh
    with world.Session() as db:
        refresh(db, FakePriceSource({"us-east-1": [Price("us-east-1", "ec2:m5.large:linux", "Hrs", 0.2)]}), ["us-east-1"])
    go(world)
    (s, lines), = snaps(world)
    assert lines[0] == ("Amazon EC2 (running servers)", 146.0) and s.price_date != "2026-12-01"


def test_a_security_only_scan_does_not_make_an_estimate(world):
    go(world, kinds=("security",))
    assert snaps(world) == []


def test_a_region_that_cannot_be_read_marks_the_estimate_incomplete_but_the_scan_finishes(world):
    world.cost.fail_on = {"all_volumes": "access_denied"}
    scan, _ = go(world)
    assert scan.status == "done"
    (s, lines), = snaps(world)
    assert s.reason == "inventory:us-east-1/ebs:access_denied" and len(lines) == 2        # only the disks are missing: servers and addresses are still counted


def test_when_the_cost_scan_fails_there_is_no_estimate(world):
    world.cost.fail = "throttled"
    scan, _ = go(world)
    assert scan.reason and snaps(world) == []


def test_only_the_last_twelve_snapshots_are_kept(world):
    for _ in range(14):
        go(world)
    ss = snaps(world)
    assert len(ss) == 12
    with world.Session() as db:
        assert len(db.scalars(select(m.CostLine)).all()) == 12 * 3                 # old lines go with their snapshot


def test_pure_save_and_latest_are_per_tenant(Session):
    with Session() as db:
        a, b = m.Tenant(name="A", api_key_hash="1"), m.Tenant(name="B", api_key_hash="2")
        db.add_all([a, b])
        db.flush()
        store.save(db, a.id, "aws", "111", None, Estimate(lines=[Line("s", "r", 1, 1.0, "b")]))
        store.save(db, a.id, "aws", "111", None, Estimate(lines=[Line("s", "r", 1, 2.0, "b")]))
        store.save(db, b.id, "aws", "111", None, Estimate(lines=[Line("s", "r", 1, 9.0, "b")]))
        db.commit()
        got = store.latest(db, a.id)
        assert len(got) == 1 and got[0][0].estimate_total == 2.0 and got[0][1][0].tenant_id == a.id
        assert store.latest(db, b.id)[0][0].estimate_total == 9.0


# ---- the API
def test_api_gate_content_and_isolation(client, Session):
    from tests.conftest import ADMIN
    keys = {}
    for name in ("A", "B"):
        keys[name] = make_tenant(client, name)
        client.put(f"/admin/tenants/{tenant_id_of(Session, name)}/watchdog", json={"enabled": True}, headers=ADMIN)
    free_key = make_tenant(client, "F")
    ha, hb, hf = hdr(keys["A"], "admin@A.com"), hdr(keys["B"], "admin@B.com"), hdr(free_key, "admin@F.com")
    assert client.get("/security/cloud/cost", headers=ha).json() == {"snapshots": [], "not_included": client.get("/security/cloud/cost", headers=ha).json()["not_included"]}
    with Session() as db:
        e = Estimate(lines=[Line("Amazon EC2 (running servers)", "r1", 2, 140.16, "m5.large: $0.096 an hour x 730 hours", ("i-1", "i-2")), Line("Amazon EBS (disks)", "r1", 1, None, "gp9: price not in our list yet")],
                     price_date="2026-12-01", last_month=300.0, forecast=320.5, reason="forecast:denied")
        store.save(db, tenant_id_of(Session, "A"), "aws", "123456789012", None, e)
        db.commit()
    got = client.get("/security/cloud/cost", headers=ha).json()
    (s,) = got["snapshots"]
    assert s["provider_label"] == "AWS" and s["estimate_total"] == 140.16 and s["unknown_lines"] == 1 and s["last_month"] == 300.0 and s["forecast"] == 320.5
    assert [ln["monthly"] for ln in s["lines"]] == [None, 140.16] and s["lines"][1]["items"] == ["i-1", "i-2"]
    assert s["reasons"] == [{"kind": "forecast", "detail": "denied", "text": "The cloud's own forecast could not be read."}]
    assert any("Data transfer" in x for x in got["not_included"])
    assert client.get("/security/cloud/cost", headers=hb).json()["snapshots"] == []             # another company sees nothing
    assert client.get("/security/cloud/cost", headers=hdr(keys["A"], "emp@x.com")).status_code == 403
    assert client.get("/security/cloud/cost", headers=hf).status_code == 403                   # Cloud Watchdog not switched on
    assert client.get("/security/cloud/cost").status_code in (401, 403)


def test_load_book_is_usable_without_any_refresh(Session):
    with Session() as db:
        assert load_book(db).usd("us-east-1", "ebs:gp3") == 0.08


# ---- AWS's own figures (Cost Explorer) beside the estimate
def test_the_scan_adds_last_month_and_the_forecast(world):
    world.cost.bills = {"2026-10": {"EC2": 90.0}, "2026-11": {"EC2": 200.0, "S3": 50.55}}
    world.cost.mtd, world.cost.forecast_rest = 100.0, 150.5
    go(world)
    (s, _), = snaps(world)
    assert (s.last_month, s.forecast, s.reason) == (250.55, 250.5, None)               # the last COMPLETE month; month so far + the rest of the month


def test_a_forecast_that_cannot_be_read_keeps_the_estimate_and_last_month(world):
    world.cost.bills = {"2026-11": {"EC2": 10.0}}
    world.cost.fail_on = {"ce_forecast": "access_denied"}
    go(world)
    (s, lines), = snaps(world)
    assert (s.last_month, s.forecast, s.reason) == (10.0, None, "forecast:access_denied") and lines


def test_new_accounts_have_no_forecast_data(world):
    world.cost.fail_on = {"ce_forecast": "no_data"}
    go(world)
    assert snaps(world)[0][0].reason == "forecast:no_data"


def test_a_bill_in_another_currency_is_not_put_beside_dollars(world):
    world.cost.currency = "EUR"
    world.cost.bills = {"2026-11": {"EC2": 10.0}}
    go(world)
    (s, _), = snaps(world)
    assert (s.last_month, s.forecast, s.reason) == (None, None, "currency:EUR")


def test_both_parts_failing_are_both_recorded(world):
    world.cost.fail_on = {"ce": "throttled"}
    go(world)                                                                          # the cost findings need the same bill: the cost scan fails, no snapshot
    assert snaps(world) == []


def test_boto_forecast_and_month_to_date(monkeypatch):
    import datetime as dt

    from app.watchdog import cost as cost_mod

    class Day(dt.date):
        @classmethod
        def today(cls):
            return cls(2026, 12, 10)
    monkeypatch.setattr(cost_mod, "date", Day)

    def ce(st):
        st.add_response("get_cost_and_usage", {"ResultsByTime": [{"TimePeriod": {"Start": "2026-12-01", "End": "2026-12-10"}, "Total": {"UnblendedCost": {"Amount": "40.5", "Unit": "USD"}}}]},
                        {"TimePeriod": {"Start": "2026-12-01", "End": "2026-12-10"}, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"]})
        st.add_response("get_cost_forecast", {"Total": {"Amount": "75.25", "Unit": "USD"}},
                        {"TimePeriod": {"Start": "2026-12-11", "End": "2027-01-01"}, "Metric": "UNBLENDED_COST", "Granularity": "MONTHLY"})
    c = client("ce", ce)
    d = BotoCostData(lambda s, r=None: c)
    assert d.month_to_date() == 40.5 and d.forecast_rest_of_month() == 75.25


def test_boto_forecast_errors_are_codes():
    def ce(st):
        st.add_client_error("get_cost_forecast", "DataUnavailableException", "Insufficient data for account 123456789012")
        st.add_client_error("get_cost_forecast", "AccessDeniedException", "not authorized")
    c = client("ce", ce)
    d = BotoCostData(lambda s, r=None: c)
    with pytest.raises(AwsError) as e:
        d.forecast_rest_of_month()
    assert e.value.reason == "no_data" and "123456789012" not in repr(e.value)
    with pytest.raises(AwsError) as e:
        d.forecast_rest_of_month()
    assert e.value.reason == "access_denied"


def test_a_bill_read_once_is_not_read_again():
    calls = []

    def ce(st):
        st.add_response("get_cost_and_usage", {"ResultsByTime": [{"TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"}, "Groups": [{"Keys": ["EC2"], "Metrics": {"UnblendedCost": {"Amount": "5", "Unit": "USD"}}}]}]})
    c = client("ce", ce)
    d = BotoCostData(lambda s, r=None: (calls.append(1), c)[1])
    assert d.monthly_cost_by_service(2) == d.monthly_cost_by_service(2) == {"2026-11": {"EC2": 5.0}} and len(calls) == 1


def test_gap_sentences():
    from app.cloud_cost_api import gap_text
    assert gap_text(100.0, 103.0, None)["text"].endswith("close to this estimate.")
    more = gap_text(100.0, 180.0, None)
    assert more["amount"] == 80.0 and more["against"] == "forecast" and "$80.00 more" in more["text"] and "this month" in more["text"]
    less = gap_text(100.0, None, 60.0)
    assert less["amount"] == -40.0 and less["against"] == "last_month" and "$40.00 less" in less["text"] and "last month" in less["text"]
    assert gap_text(100.0, None, None) is None


def test_api_shows_the_gap_and_hides_it_for_other_currencies(client, Session):
    from tests.conftest import ADMIN
    key = make_tenant(client, "G")
    tid = tenant_id_of(Session, "G")
    client.put(f"/admin/tenants/{tid}/watchdog", json={"enabled": True}, headers=ADMIN)
    with Session() as db:
        store.save(db, tid, "aws", "1", None, Estimate(lines=[Line("s", "r", 1, 100.0, "b")], forecast=180.0, last_month=150.0))
        store.save(db, tid, "azure", "2", None, Estimate(lines=[Line("s", "r", 1, 100.0, "b")], currency="GBP", forecast=500.0))
        db.commit()
    got = {s["provider"]: s for s in client.get("/security/cloud/cost", headers=hdr(key, "admin@G.com")).json()["snapshots"]}
    assert got["aws"]["gap"]["amount"] == 80.0 and got["azure"]["gap"] is None


# ---- databases, load balancers, NAT gateways
def test_databases_load_balancers_and_nat_are_priced():
    from app.watchdog.cost import DbInv, LbInv, NatInv
    from app.watchdog.estimate import elb_lines, nat_lines, rds_lines
    b = book(**{"rds:db.m5.large:postgresql:single": 0.2, "rds:db.m5.large:postgresql:multi": 0.4, "rds-storage:gp:single": 0.1, "rds-storage:gp:multi": 0.2,
                "elb:alb": 0.025, "elb:classic": 0.03, "nat:gateway": 0.05})
    dbs = [DbInv("a", "db.m5.large", "postgres", False, 100, "gp2", "available"), DbInv("b", "db.m5.large", "postgres", True, 50, "gp3", "available"),
           DbInv("c", "db.m5.large", "postgres", False, 20, "gp2", "stopped"), DbInv("d", "db.r5.large", "aurora-mysql", False, 1, "aurora", "available")]
    lines = {(ln.service, ln.basis.split(":")[0].split(" x $")[0]): ln for ln in rds_lines("r1", dbs, b)}
    assert lines[("Amazon RDS (databases)", "db.m5.large postgresql, Single-AZ")].count == 1                       # the stopped one pays no instance charge
    assert lines[("Amazon RDS (databases)", "db.m5.large postgresql, Single-AZ")].monthly_usd == round(0.2 * 730, 2)
    assert lines[("Amazon RDS (databases)", "db.m5.large postgresql, Multi-AZ")].monthly_usd == round(0.4 * 730, 2)
    assert lines[("Amazon RDS (databases)", "db.r5.large auroramysql, Single-AZ")].monthly_usd is None             # no price: unknown
    gp_single = lines[("Amazon RDS (database storage)", "gp2, 120 GB, Single-AZ")]                                 # storage counts even when stopped
    assert gp_single.monthly_usd == 12.0 and gp_single.count == 2
    assert lines[("Amazon RDS (database storage)", "gp3, 50 GB, Multi-AZ")].monthly_usd == 10.0
    assert not any("aurora" in k[1] and "storage" in k[0] for k in lines)                                           # Aurora storage is not modelled
    lb = elb_lines("r1", [LbInv("app1", "alb"), LbInv("app2", "alb"), LbInv("old", "classic"), LbInv("n", "nlb")], b)
    assert [(ln.count, ln.monthly_usd) for ln in lb] == [(2, round(2 * 0.025 * 730, 2)), (1, round(0.03 * 730, 2)), (1, None)]      # alb, classic, nlb (no price for nlb here)
    assert "fixed charge only" in lb[0].basis
    nat = nat_lines("r1", [NatInv("nat-1"), NatInv("nat-2")], b)
    assert nat[0].monthly_usd == round(2 * 0.05 * 730, 2) and nat_lines("r1", [], b) == []


def test_engine_families():
    from app.watchdog.estimate import engine_family
    assert [engine_family(e) for e in ("postgres", "PostgreSQL", "mysql", "aurora-mysql", "Aurora PostgreSQL", "sqlserver-se", "SQL Server", "oracle-ee", "mariadb", "")] == \
        ["postgresql", "postgresql", "mysql", "auroramysql", "aurorapostgresql", "sqlserver", "sqlserver", "oracle", "mariadb", "unknown"]


def test_boto_inventory_for_databases_load_balancers_and_nat():
    def rds(st):
        st.add_response("describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "orders", "DBInstanceClass": "db.t3.small", "Engine": "postgres", "MultiAZ": True,
                                                                  "AllocatedStorage": 100, "StorageType": "gp3", "DBInstanceStatus": "available"}]})

    def elbv2(st):
        st.add_response("describe_load_balancers", {"LoadBalancers": [{"LoadBalancerName": "web", "Type": "application"}, {"LoadBalancerName": "tcp", "Type": "network"}]})

    def elb(st):
        st.add_response("describe_load_balancers", {"LoadBalancerDescriptions": [{"LoadBalancerName": "legacy"}]})

    def ec2(st):
        st.add_response("describe_nat_gateways", {"NatGateways": [{"NatGatewayId": "nat-1"}]}, {"Filter": [{"Name": "state", "Values": ["available", "pending"]}]})
    stubs = {"rds": rds, "elbv2": elbv2, "elb": elb, "ec2": ec2}
    made = {}
    d = BotoCostData(lambda s, r=None: made.setdefault(s, client(s, stubs[s])))
    from app.watchdog.cost import DbInv, LbInv, NatInv
    assert d.all_databases("us-east-1") == [DbInv("orders", "db.t3.small", "postgres", True, 100, "gp3", "available")]
    assert d.all_load_balancers("us-east-1") == [LbInv("web", "alb"), LbInv("tcp", "nlb"), LbInv("legacy", "classic")]
    assert d.all_nat_gateways("us-east-1") == [NatInv("nat-1")]


def test_a_kind_that_cannot_be_read_does_not_cost_the_others(world):
    world.cost.fail_on = {"all_databases": "access_denied", "all_nat_gateways": "access_denied"}
    go(world)
    (s, lines), = snaps(world)
    assert s.reason == "inventory:us-east-1/rds:access_denied;us-east-1/nat:access_denied"
    assert [ln[0] for ln in lines] == ["Amazon EC2 (running servers)", "Amazon EBS (disks)", "Elastic IP addresses"]


def test_the_scan_includes_databases_load_balancers_and_nat(world):
    from app.watchdog.cost import DbInv, LbInv, NatInv
    world.cost.inv_dbs = {"us-east-1": [DbInv("orders", "db.t3.medium", "postgres", False, 100, "gp2", "available")]}
    world.cost.inv_lbs = {"us-east-1": [LbInv("web", "alb")]}
    world.cost.inv_nats = {"us-east-1": [NatInv("nat-1")]}
    go(world)
    (s, lines), = snaps(world)
    assert dict(lines)["Amazon RDS (databases)"] == round(0.072 * 730, 2) and dict(lines)["Amazon RDS (database storage)"] == 11.5
    assert dict(lines)["Elastic Load Balancing"] == round(0.0225 * 730, 2) and dict(lines)["NAT gateways"] == round(0.045 * 730, 2)
    assert s.unknown_lines == 0 and s.reason is None


# ---- storage buckets and functions
def test_s3_and_lambda_lines():
    from app.watchdog.cost import BucketInv, FunctionInv
    from app.watchdog.estimate import GB, lambda_lines, s3_lines
    b = book(**{"s3:standard": 0.02, "lambda:request": 0.0000002, "lambda:gbsecond": 0.00002})
    (ln,) = s3_lines("r1", [BucketInv("big", 100 * GB), BucketInv("small", 50 * GB), BucketInv("new", None)], b)
    assert ln.count == 3 and ln.monthly_usd == 3.0 and "150.0 GB" in ln.basis and "1 bucket(s) with no size reading yet" in ln.basis and ln.items == ("big", "small")
    assert s3_lines("r1", [], b) == [] and s3_lines("r1", [BucketInv("x", 1)], book())[0].monthly_usd is None
    fns = [FunctionInv("api", 512, 1_000_000, 200.0), FunctionInv("idle", 128, 0, 0.0), FunctionInv("cron", 1024, 100, 1000.0)]
    (lf,) = lambda_lines("r1", fns, b)
    gbs = 1_000_000 * 0.2 * 0.5 + 100 * 1.0 * 1.0
    assert lf.count == 2 and lf.monthly_usd == round(1_000_100 * 0.0000002 + gbs * 0.00002, 2) and lf.items == ("api", "cron")      # an idle function costs nothing
    assert lambda_lines("r1", [FunctionInv("idle", 128, 0, 0.0)], b) == [] and lambda_lines("r1", fns, book())[0].monthly_usd is None


def test_boto_inventory_for_buckets_and_functions():
    import datetime as dt
    ts = dt.datetime.now(dt.timezone.utc)

    def s3(st):
        st.add_response("list_buckets", {"Buckets": [{"Name": "a"}, {"Name": "b"}, {"Name": "c"}]})
        st.add_response("get_bucket_location", {"LocationConstraint": "ap-south-1"}, {"Bucket": "a"})
        st.add_response("get_bucket_location", {"LocationConstraint": ""}, {"Bucket": "b"})
        st.add_response("get_bucket_location", {"LocationConstraint": "EU"}, {"Bucket": "c"})

    def cw(st):
        st.add_response("get_metric_statistics", {"Datapoints": [{"Timestamp": ts - dt.timedelta(days=2), "Average": 1.0}, {"Timestamp": ts, "Average": 2048.0}]})   # a (ap-south-1): newest point
        for v in (500.0, 2000.0):                                                                                                                                      # then lambda: invocations, duration
            st.add_response("get_metric_statistics", {"Datapoints": [{"Timestamp": ts, "Sum": v, "Average": v}]})

    def lam(st):
        st.add_response("list_functions", {"Functions": [{"FunctionName": "api", "MemorySize": 256}]})
    stubs = {"s3": s3, "cloudwatch": cw, "lambda": lam}
    made = {}
    d = BotoCostData(lambda s, r=None: made.setdefault(s, client(s, stubs[s])))
    from app.watchdog.cost import BucketInv, FunctionInv
    assert d.all_buckets("ap-south-1") == [BucketInv("a", 2048)]
    assert d.all_functions("ap-south-1") == [FunctionInv("api", 256, 500, 2000.0)]


def test_the_scan_includes_buckets_and_functions(world):
    from app.watchdog.cost import BucketInv, FunctionInv
    from app.watchdog.estimate import GB
    world.cost.inv_buckets = {"us-east-1": [BucketInv("logs", 200 * GB)]}
    world.cost.inv_functions = {"us-east-1": [FunctionInv("api", 512, 2_000_000, 100.0)]}
    go(world)
    (s, lines), = snaps(world)
    d = dict(lines)
    assert d["Amazon S3 (storage)"] == 4.6 and d["AWS Lambda (functions)"] == round(2_000_000 * 0.0000002 + 100_000 * 0.0000166667, 2)
    world.cost.fail_on = {"all_buckets": "access_denied"}
    go(world)
    assert snaps(world)[1][0].reason == "inventory:us-east-1/s3:access_denied" and "AWS Lambda (functions)" in dict(snaps(world)[1][1])
