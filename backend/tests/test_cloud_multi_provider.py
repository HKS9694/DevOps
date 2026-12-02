"""Two clouds in one company: findings, scans and refusals stay separate per provider and account."""
import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.cloud.provider import FakeProvider
from app.watchdog.scanner import RawFinding
from app.watchdog.service import ScanRefused, connected_providers, precheck, reconcile, run_scan

SG = "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
ST = "storage_ensure_encryption_with_customer_managed_keys"


class Other(FakeProvider):
    """A second cloud: same fake behaviour, different name and account."""
    name = "azure"

    def account_refs(self, conn):
        return ["sub-1"]


def F(check, resource, failed=True, sev="high", ref="", region="us-east-1"):
    return RawFinding(check, resource, region, sev, failed, account_ref=ref)


@pytest.fixture()
def tid(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h", plan="pro")
        db.add(t)
        db.flush()
        db.add(m.AwsConnection(tenant_id=t.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/ro",
                               external_id_enc=crypto.encrypt("x"), status="connected"))
        db.add(m.CloudConnection(tenant_id=t.id, provider="azure", tenant_ref="d" * 8, client_id="c" * 8,
                                 secret_enc=crypto.encrypt("s"), account_refs="sub-1", status="connected"))
        db.commit()
        return t.id


def both(aws_findings, az_findings, **kw):
    aws, az = FakeProvider(security=aws_findings, **kw), Other(security=az_findings, **kw)
    aws.name = "aws"
    return aws, az, {"aws": aws, "azure": az}


def findings(Session):
    with Session() as db:
        return db.scalars(select(m.WatchdogFinding).order_by(m.WatchdogFinding.id)).all()


def test_a_company_with_two_clouds_gets_one_scan_record_per_cloud(Session, tid):
    aws, az, reg = both([F(SG, "sg-1")], [F(ST, "st-1")])
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers=reg)
    assert aws.calls == ["verify", "security", "cost"] and az.calls == ["verify", "security", "cost"]
    assert len(new) == 2 and scan.status == "done"
    with Session() as db:
        scans = db.scalars(select(m.WatchdogScan).order_by(m.WatchdogScan.id)).all()
    assert [(s.provider, s.status) for s in scans] == [("aws", "done"), ("azure", "done")]
    assert {(f.provider, f.account_ref) for f in findings(Session)} == {("aws", "fake-1"), ("azure", "sub-1")}


def test_one_clouds_scan_never_resolves_the_others_findings(Session, tid):
    aws, az, reg = both([F(SG, "r1")], [F(ST, "r1")])
    with Session() as db:
        run_scan(db, tid, None, None, providers=reg, enforce_interval=False)
    aws.security = [F(SG, "r1", failed=False)]                         # AWS now says its check passes
    az.security = [F(ST, "r1")]                                         # Azure is still failing
    with Session() as db:
        run_scan(db, tid, None, None, providers=reg, enforce_interval=False)
    st = {(f.provider, f.check_id): f.status for f in findings(Session)}
    assert st == {("aws", SG): "resolved", ("azure", ST): "new"}
    az.security = [F(ST, "r1", failed=False)]                          # now Azure's passes; AWS is not scanned for it
    aws.security = []
    with Session() as db:
        run_scan(db, tid, None, None, providers=reg, enforce_interval=False)
    st = {(f.provider, f.check_id): f.status for f in findings(Session)}
    assert st == {("aws", SG): "resolved", ("azure", ST): "resolved"}


def test_reconcile_is_scoped_to_provider_and_account(Session, tid):
    with Session() as db:
        now = m.now()
        reconcile(db, tid, [F(SG, "same-id")], now, provider="aws", account_ref="111")
        reconcile(db, tid, [F(SG, "same-id")], now, provider="aws", account_ref="222")          # same resource id, other account
        reconcile(db, tid, [F(SG, "same-id")], now, provider="azure", account_ref="111")        # same id and ref, other cloud
        db.commit()
        assert len(db.scalars(select(m.WatchdogFinding)).all()) == 3
        reconcile(db, tid, [F(SG, "same-id", failed=False)], now, ran={SG}, provider="aws", account_ref="111")
        db.commit()
        st = {(f.provider, f.account_ref): f.status for f in db.scalars(select(m.WatchdogFinding))}
    assert st == {("aws", "111"): "resolved", ("aws", "222"): "new", ("azure", "111"): "new"}


def test_a_failing_cloud_does_not_stop_the_other_and_the_best_scan_is_returned(Session, tid):
    aws, az, reg = both([F(SG, "sg-1")], [], fail={"security": "timeout", "cost": "timeout"})
    aws.fail = {}                                                                 # only Azure fails
    az.fail = {"security": "timeout", "cost": "timeout"}
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers=reg)
    assert scan.provider == "aws" and scan.status == "done" and len(new) == 1
    with Session() as db:
        st = {s.provider: s.status for s in db.scalars(select(m.WatchdogScan))}
    assert st == {"aws": "done", "azure": "failed"}


def test_all_clouds_failing_returns_a_failed_scan(Session, tid):
    aws, az, reg = both([], [], fail={"security": "timeout", "cost": "timeout"})
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers=reg)
    assert scan.status == "failed" and new == []


def test_a_rejected_cloud_is_skipped_but_the_other_still_scans(Session, tid):
    aws, az, reg = both([F(SG, "sg-1")], [F(ST, "st-1")])
    az.ok = False
    with Session() as db:
        scan, new = run_scan(db, tid, None, None, providers=reg)
    assert az.calls == ["verify"] and aws.calls == ["verify", "security", "cost"] and len(new) == 1


def test_every_cloud_rejected_is_a_refusal(Session, tid):
    aws, az, reg = both([], [])
    aws.ok = az.ok = False
    with Session() as db, pytest.raises(ScanRefused) as e:
        run_scan(db, tid, None, None, providers=reg)
    assert e.value.reason == "role_not_ok"


def test_too_soon_is_per_cloud_and_a_running_scan_blocks_all(Session, tid):
    aws, az, reg = both([], [])
    with Session() as db:
        run_scan(db, tid, None, None, providers=reg)
        with pytest.raises(ScanRefused) as e:                                    # both just scanned
            run_scan(db, tid, None, None, providers=reg)
        assert e.value.reason == "too_soon"
        old = db.scalars(select(m.WatchdogScan).where(m.WatchdogScan.provider == "aws")).one()
        old.started_at = m.now().replace(year=2000)                              # AWS is due again, Azure is not
        db.commit()
        aws.calls.clear(), az.calls.clear()
        run_scan(db, tid, None, None, providers=reg)
        assert aws.calls and not az.calls
        db.add(m.WatchdogScan(tenant_id=tid, status="running", provider="azure", started_at=m.now()))
        db.commit()
        with pytest.raises(ScanRefused) as e:
            run_scan(db, tid, None, None, providers=reg, enforce_interval=False)
        assert e.value.reason == "already_running"


def test_connected_providers_and_precheck_see_other_clouds(Session):
    with Session() as db:
        t = m.Tenant(name="Z", api_key_hash="z", plan="pro")
        db.add(t)
        db.flush()
        with pytest.raises(ScanRefused) as e:
            precheck(db, t.id)
        assert e.value.reason == "no_connection"
        db.add(m.CloudConnection(tenant_id=t.id, provider="azure", tenant_ref="d" * 8, client_id="c" * 8, secret_enc="x"))
        db.commit()
        assert connected_providers(db, t.id) == ["azure"]
        precheck(db, t.id)                                                       # an Azure-only company can be scanned


def test_a_provider_missing_from_the_registry_is_not_scanned(Session, tid):
    aws = FakeProvider()
    aws.name = "aws"
    with Session() as db:
        run_scan(db, tid, None, None, providers={"aws": aws})
    with Session() as db:
        assert {s.provider for s in db.scalars(select(m.WatchdogScan))} == {"aws"}


def test_cost_findings_keep_their_currency(Session, tid):
    cost = RawFinding("cost_unattached_ebs_volume", "d1", "uksouth", "low", True, category="cost", saving_cents=1200, currency="GBP")
    az = Other(cost=[cost], cost_ran={"cost_unattached_ebs_volume"})
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": az}, kinds=("cost",))
    f = [x for x in findings(Session) if x.provider == "azure"][0]
    assert (f.currency, f.est_monthly_saving_cents, f.account_ref) == ("GBP", 1200, "sub-1")
