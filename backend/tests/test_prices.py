import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models as m
from app.watchdog import prices as P
from app.watchdog.aws import AwsError


def ec2_item(itype, usd, os_="Linux", tenancy="Shared", sw="NA", cap="Used", unit="Hrs"):
    return json.dumps({"product": {"attributes": {"instanceType": itype, "operatingSystem": os_, "tenancy": tenancy, "preInstalledSw": sw, "capacitystatus": cap}},
                       "terms": {"OnDemand": {"A": {"priceDimensions": {"A.1": {"unit": unit, "pricePerUnit": {"USD": str(usd)}}}}}}})


def ebs_item(vt, usd):
    return json.dumps({"product": {"attributes": {"volumeApiName": vt}},
                       "terms": {"OnDemand": {"A": {"priceDimensions": {"A.1": {"unit": "GB-Mo", "pricePerUnit": {"USD": str(usd)}}}}}}})


def test_ec2_parse_keeps_only_linux_shared_on_demand_and_the_lowest_price():
    items = [ec2_item("m5.large", 0.101), ec2_item("m5.large", 0.2), ec2_item("m5.large", 0.5, os_="Windows"), ec2_item("m5.large", 0.3, tenancy="Dedicated"),
             ec2_item("m5.large", 0.4, sw="SQL Std"), ec2_item("m5.large", 0.6, cap="UnusedCapacityReservation"), ec2_item("t3.micro", 0.0108),
             ec2_item("t3.nano", 0), "not json", json.dumps({"product": {}}), ec2_item("c5.large", 0.1, unit="Quantity")]
    got = P.parse_ec2(items, "ap-south-1")
    assert [(p.sku, p.usd) for p in got] == [("ec2:m5.large:linux", 0.101), ("ec2:t3.micro:linux", 0.0108)]
    assert all(p.region == "ap-south-1" and p.unit == "Hrs" for p in got)


def test_ebs_and_eip_parse():
    assert [(p.sku, p.usd) for p in P.parse_ebs([ebs_item("gp3", 0.0912), ebs_item("gp2", 0.114), "bad"], "ap-south-1")] == [("ebs:gp2", 0.114), ("ebs:gp3", 0.0912)]
    eip = P.parse_eip([ec2_item("x", 0.005), ec2_item("y", 0.007)], "us-east-1")
    assert [(p.sku, p.usd, p.unit) for p in eip] == [("eip:address", 0.005, "Hrs")]
    assert P.parse_eip([], "us-east-1") == []


class FakeClient:
    def __init__(self):
        self.calls = []

    def get_products(self, **kw):
        self.calls.append(kw)
        fl = {f["Field"]: f["Value"] for f in kw["Filters"]}
        if fl.get("productFamily") == "Compute Instance":
            if kw.get("NextToken") is None:
                return {"PriceList": [ec2_item("m5.large", 0.101)], "NextToken": "p2"}
            return {"PriceList": [ec2_item("t3.micro", 0.0108)]}
        if fl.get("productFamily") == "Storage":
            return {"PriceList": [ebs_item("gp3", 0.0912)]}
        return {"PriceList": [ec2_item("ip", 0.005)]}


def test_pricing_api_source_uses_display_names_pages_and_reads_only():
    c = FakeClient()
    got = P.PricingApiSource(c).prices("ap-south-1")
    assert {p.sku for p in got} == {"ec2:m5.large:linux", "ec2:t3.micro:linux", "ebs:gp3", "eip:address"}
    assert {kw["ServiceCode"] for kw in c.calls} == {"AmazonEC2", "AmazonRDS", "AWSELB", "AmazonS3", "AWSLambda"}      # only price lookups, nothing else
    assert all({f["Value"] for f in kw["Filters"] if f["Field"] == "location"} == {"Asia Pacific (Mumbai)"} for kw in c.calls)
    assert len(c.calls) == 10                                              # instances (2 pages), disks, address, 2 database lookups, load balancers, NAT, S3, Lambda


def test_pricing_api_errors_become_codes():
    class Boom:
        def get_products(self, **kw):
            raise RuntimeError("secret detail")
    with pytest.raises(AwsError) as e:
        P.PricingApiSource(Boom()).prices("us-east-1")
    assert "secret" not in e.value.reason
    with pytest.raises(AwsError) as e:
        P.PricingApiSource(FakeClient()).prices("mars-1")
    assert e.value.reason == "unknown_region"


def test_book_has_the_seed_until_a_refresh_and_unknown_stays_unknown(Session):
    with Session() as db:
        b = P.load_book(db)
        assert b.usd("us-east-1", "ec2:m5.large:linux") == 0.096 and b.dated == "2026-12-01"
        assert b.usd("ap-south-1", "ec2:m5.large:linux") is None                     # no seed outside us-east-1: unknown, not zero
        assert b.usd("us-east-1", "ec2:imaginary.type:linux") is None


def test_refresh_stores_overrides_the_seed_and_records_the_run(Session):
    src = P.FakePriceSource({"ap-south-1": [P.Price("ap-south-1", "ec2:m5.large:linux", "Hrs", 0.101)],
                             "us-east-1": [P.Price("us-east-1", "ec2:m5.large:linux", "Hrs", 0.1)]})
    with Session() as db:
        out = P.refresh(db, src, ["ap-south-1", "us-east-1", "ap-south-1"])
        assert out == {"status": "ok", "stored": 2, "ok": ["ap-south-1", "us-east-1"], "failed": {}} and src.calls == ["ap-south-1", "us-east-1"]
        b = P.load_book(db)
        assert b.usd("ap-south-1", "ec2:m5.large:linux") == 0.101 and b.usd("us-east-1", "ec2:m5.large:linux") == 0.1     # refresh beats the seed
        assert b.usd("us-east-1", "ebs:gp3") == 0.08                                                                  # seed still fills the gaps
        assert b.dated != "2026-12-01"
        assert db.scalars(select(m.PriceRefresh)).one().status == "ok"


def test_a_failed_or_empty_region_keeps_its_old_prices(Session):
    now = m.now()
    with Session() as db:
        P.refresh(db, P.FakePriceSource({"ap-south-1": [P.Price("ap-south-1", "ec2:m5.large:linux", "Hrs", 0.101)]}), ["ap-south-1"], now)
        out = P.refresh(db, P.FakePriceSource({"us-east-1": []}, fail={"ap-south-1": "timeout"}), ["ap-south-1", "us-east-1"], now + timedelta(days=30))
        assert out["status"] == "failed" and out["failed"] == {"ap-south-1": "timeout", "us-east-1": "empty"}
        assert P.load_book(db).usd("ap-south-1", "ec2:m5.large:linux") == 0.101                # nothing was emptied
        runs = db.scalars(select(m.PriceRefresh).order_by(m.PriceRefresh.id)).all()
        assert [r.status for r in runs] == ["ok", "failed"] and "ap-south-1:timeout" in runs[1].regions_failed


def test_partial_refresh_updates_existing_rows_in_place(Session):
    now = m.now()
    with Session() as db:
        P.refresh(db, P.FakePriceSource({"ap-south-1": [P.Price("ap-south-1", "ebs:gp3", "GB-Mo", 0.09)]}), ["ap-south-1"], now)
        out = P.refresh(db, P.FakePriceSource({"ap-south-1": [P.Price("ap-south-1", "ebs:gp3", "GB-Mo", 0.1)]}, fail={"eu-west-1": "denied"}),
                        ["ap-south-1", "eu-west-1"], now + timedelta(days=31))
        assert out["status"] == "partial"
        assert len(db.scalars(select(m.PriceEntry)).all()) == 1 and P.load_book(db).usd("ap-south-1", "ebs:gp3") == 0.1


def test_regions_in_use_are_the_defaults_plus_what_companies_ticked(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h")
        db.add(t)
        db.flush()
        db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/x", external_id_enc="x", regions="eu-west-2,mars-1, ap-south-1"))
        db.commit()
        assert P.regions_in_use(db, ["ap-south-1", "us-east-1"]) == ["ap-south-1", "us-east-1", "eu-west-2"]


def test_the_refresh_job_runs_with_a_fake_source(Session, monkeypatch):
    from app import deps, jobs
    monkeypatch.setattr(deps, "get_price_source", lambda: P.FakePriceSource({"us-east-1": [P.Price("us-east-1", "ebs:gp3", "GB-Mo", 0.08)], "ap-south-1": [P.Price("ap-south-1", "ebs:gp3", "GB-Mo", 0.09)]}))
    monkeypatch.setattr(deps, "get_azure_price_source", lambda: P.FakePriceSource())
    monkeypatch.setattr(jobs, "SessionLocal", Session)
    assert jobs.main(["refresh-prices"]) == 0
    with Session() as db:
        assert P.load_book(db).usd("ap-south-1", "ebs:gp3") == 0.09
    monkeypatch.setattr(deps, "get_price_source", lambda: P.FakePriceSource(fail={"us-east-1": "timeout", "ap-south-1": "timeout"}))
    monkeypatch.setattr(deps, "get_azure_price_source", lambda: P.FakePriceSource(fail={r: "timeout" for r in P.AZURE_DEFAULT_REGIONS}))
    assert jobs.main(["refresh-prices"]) == 1


def rds_item(**attrs):
    unit = attrs.pop("unit", "Hrs")
    usd = attrs.pop("usd")
    return json.dumps({"product": {"attributes": attrs}, "terms": {"OnDemand": {"A": {"priceDimensions": {"A.1": {"unit": unit, "pricePerUnit": {"USD": str(usd)}}}}}}})


def test_rds_parse_keeps_the_lowest_licence_variant_and_maps_engines_and_storage():
    items = [rds_item(instanceType="db.m5.large", databaseEngine="PostgreSQL", deploymentOption="Single-AZ", usd=0.178),
             rds_item(instanceType="db.m5.large", databaseEngine="PostgreSQL", deploymentOption="Multi-AZ", usd=0.356),
             rds_item(instanceType="db.m5.large", databaseEngine="SQL Server", deploymentOption="Single-AZ", usd=0.9),
             rds_item(instanceType="db.m5.large", databaseEngine="SQL Server", deploymentOption="Single-AZ", usd=0.4),
             rds_item(instanceType="db.m5.large", databaseEngine="Aurora PostgreSQL", deploymentOption="Single-AZ", usd=0.29),
             rds_item(instanceType="db.m5.large", databaseEngine="MySQL", deploymentOption="Multi-AZ (readable standbys)", usd=1),
             rds_item(volumeType="General Purpose", deploymentOption="Single-AZ", unit="GB-Mo", usd=0.115),
             rds_item(volumeType="Provisioned IOPS", deploymentOption="Multi-AZ", unit="GB-Mo", usd=0.25),
             rds_item(volumeType="Weird", deploymentOption="Single-AZ", unit="GB-Mo", usd=1), "bad"]
    got = {p.sku: p.usd for p in P.parse_rds(items, "r")}
    assert got == {"rds:db.m5.large:postgresql:single": 0.178, "rds:db.m5.large:postgresql:multi": 0.356, "rds:db.m5.large:sqlserver:single": 0.4,
                   "rds:db.m5.large:aurorapostgresql:single": 0.29, "rds-storage:gp:single": 0.115, "rds-storage:io:multi": 0.25}


def test_elb_and_nat_parse():
    elb = [rds_item(productFamily="Load Balancer-Application", usagetype="USE1-LoadBalancerUsage", usd=0.0225),
           rds_item(productFamily="Load Balancer-Application", usagetype="USE1-LCUUsage", usd=0.008),
           rds_item(productFamily="Load Balancer-Network", usagetype="USE1-LoadBalancerUsage", usd=0.0225),
           rds_item(productFamily="Load Balancer", usagetype="USE1-LoadBalancerUsage", usd=0.025),
           rds_item(productFamily="Load Balancer-Gateway", usagetype="USE1-LoadBalancerUsage", usd=0.0125)]
    assert {p.sku: p.usd for p in P.parse_elb(elb, "r")} == {"elb:alb": 0.0225, "elb:nlb": 0.0225, "elb:classic": 0.025, "elb:gwlb": 0.0125}
    nat = [rds_item(usagetype="USE1-NatGateway-Hours", usd=0.045), rds_item(usagetype="USE1-NatGateway-Bytes", unit="GB", usd=0.045)]
    assert [(p.sku, p.usd) for p in P.parse_nat(nat, "r")] == [("nat:gateway", 0.045)] and P.parse_nat([], "r") == []


def tier_item(unit, tiers, **attrs):
    dims = {f"d{i}": {"unit": unit, "beginRange": str(b), "pricePerUnit": {"USD": str(u)}} for i, (b, u) in enumerate(tiers)}
    return json.dumps({"product": {"attributes": attrs}, "terms": {"OnDemand": {"A": {"priceDimensions": dims}}}})


def test_s3_and_lambda_parse_use_the_first_tier():
    s3 = [tier_item("GB-Mo", [(0, 0.023), (51200, 0.022), (512000, 0.021)], volumeType="Standard"), tier_item("GB-Mo", [(0, 0.0125)], volumeType="Standard - Infrequent Access")]
    assert [(p.sku, p.usd) for p in P.parse_s3(s3, "r")] == [("s3:standard", 0.023)]
    lam = [tier_item("Requests", [(0, 0.0000002)], group="AWS-Lambda-Requests"), tier_item("Lambda-GB-Second", [(0, 0.0000166667), (6000000000, 0.000015)], group="AWS-Lambda-Duration"),
           tier_item("Lambda-GB-Second", [(0, 0.0000133334)], group="AWS-Lambda-Duration-ARM"), tier_item("Requests", [(0, 0.1)], group="Other")]
    assert [(p.sku, p.usd) for p in P.parse_lambda(lam, "r")] == [("lambda:gbsecond", 0.0000166667), ("lambda:request", 0.0000002)]
    assert P.parse_s3([], "r") == [] and P.parse_lambda(["bad"], "r") == []
