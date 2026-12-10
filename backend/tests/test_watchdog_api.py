import pytest
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from app.watchdog.cost import FakeCostData, Volume
from app.watchdog.scanner import RawFinding
from app.watchdog.service import ScanRefused, run_scan
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.fake_scanner import FakeScanRunner

ACCT = "123456789012"
OK = [PolicyDoc("p", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"}]})]
SG, ROOT, S3 = ("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "iam_root_mfa_enabled",
                "s3_bucket_level_public_access_block")


class FakeQueue:
    def __init__(self, Session, aws, runner):
        self.Session, self.aws, self.runner, self.jobs = Session, aws, runner, []

    def enqueue(self, func, tenant_id):
        self.jobs.append((func.__name__, tenant_id))
        with self.Session() as db:
            try:
                run_scan(db, tenant_id, self.aws, self.runner)
            except ScanRefused:        # the real job body reports this as "skipped"
                pass
        return "test"


class Env:
    def __init__(self, client, Session, aws, runner, name="A", enable=True):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            client.put(f"/admin/tenants/{self.tid}/watchdog", json={"enabled": True}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")
        self.arn = f"arn:aws:iam::{ACCT}:role/{name.lower()}"
        aws.sessions[self.arn] = FakeAwsSession(OK, cost=FakeCostData(volumes={"us-east-1": [Volume("vol-1", 100, "gp3")]}))

    def connect(self, **extra):
        return self.client.put("/security/aws", json={"account_id": ACCT, "role_arn": self.arn, **extra}, headers=self.admin)


@pytest.fixture()
def rig(client, Session, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    aws, runner = FakeAwsConnector(), FakeScanRunner()
    q = FakeQueue(Session, aws, runner)
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: aws
    main.app.dependency_overrides[deps.get_queue] = lambda: q
    r = type("R", (), {})()
    r.client, r.Session, r.aws, r.runner, r.queue = client, Session, aws, runner, q
    r.env = lambda name="A", enable=True: Env(client, Session, aws, runner, name, enable)
    return r


def rows(Session, model):
    with Session() as db:
        return db.scalars(select(model)).all()


def scan(rig, e):
    return rig.client.post("/security/aws/scan", headers=e.admin)


def test_scan_end_to_end_findings_cards_summary_and_alert(rig):
    e = rig.env()
    e.connect()
    rig.runner.results = [RawFinding(SG, "sg-1", "us-east-1", "high", True), RawFinding(SG, "sg-2", "us-east-1", "high", True),
                          RawFinding(ROOT, "<root>", "us-east-1", "high", True), RawFinding(S3, "b1", "us-east-1", "low", True)]
    r = scan(rig, e)
    assert r.status_code == 202 and r.json() == {"queued": True} and rig.queue.jobs == [("run_watchdog_scan", e.tid)]
    scans = rig.client.get("/security/aws/scans", headers=e.admin).json()
    assert scans[0]["status"] == "done" and scans[0]["findings_new"] == 5 and scans[0]["reason"] is None

    f = rig.client.get("/security/aws/findings", headers=e.admin)
    data = f.json()
    assert f.headers["X-Total-Count"] == "5"
    assert [x["severity"] for x in data] == ["high", "high", "high", "low", "low"]            # worst first
    top = data[0]
    assert set(top) == {"id", "category", "check_id", "title", "why", "fix", "resource", "region", "severity", "status",
                        "est_monthly_saving_cents", "currency", "provider", "account_ref", "first_seen_at", "last_seen_at"}
    assert (top["provider"], top["currency"]) == ("aws", "USD") and top["account_ref"] == "123456789012"
    assert top["title"] and top["fix"] and "guarantee" not in (top["why"] + top["fix"]).lower()
    cost = rig.client.get("/security/aws/findings", params={"category": "cost"}, headers=e.admin).json()
    assert [(c["resource"], c["est_monthly_saving_cents"]) for c in cost] == [("vol-1", 800)]
    s = rig.client.get("/security/aws/summary", headers=e.admin).json()
    assert s["open_security"] == {"high": 3, "medium": 0, "low": 1} and s["open_cost"] == 1 and s["est_monthly_saving_cents"] == 800
    assert s["advisory_score"] == 100 - 45 - 1 and "not a certification" in s["note"].lower()

    # EsySecure Watch makes no helpdesk ticket and uses no chat bot: the shared alert (email to the admins only) carries it
    assert rows(rig.Session, m.Ticket) == [] and rows(rig.Session, m.Notification) == []
    alerts = [x for x in rows(rig.Session, m.SecurityAlert) if x.channel == "email" and x.mode == "instant"]
    assert alerts and all(x.status == "queued" for x in alerts)
    with rig.Session() as db:
        assert all(db.get(m.User, x.recipient_id).is_admin for x in alerts)
    assert sum(1 for x in rows(rig.Session, m.WatchdogFinding) if x.alerted_at) == 3


def test_no_alert_without_new_high_findings_and_none_on_a_rescan(rig):
    e = rig.env()
    e.connect()
    rig.runner.results = [RawFinding(S3, "b1", "us-east-1", "low", True)]
    scan(rig, e)
    assert rows(rig.Session, m.SecurityAlert) == []
    rig.runner.results = [RawFinding(SG, "sg-1", "us-east-1", "high", True)]
    with rig.Session() as db:
        run_scan(db, e.tid, rig.aws, rig.runner, enforce_interval=False)
        run_scan(db, e.tid, rig.aws, rig.runner, enforce_interval=False)
        admins = len(db.scalars(select(m.User).where(m.User.tenant_id == e.tid, m.User.is_admin.is_(True))).all())
    assert len([x for x in rows(rig.Session, m.SecurityAlert) if x.mode == "instant"]) == admins          # told once per admin, not again on the rescan


def test_scan_refusals(rig):
    e = rig.env()
    assert scan(rig, e).status_code == 404                                  # no connection
    e.connect()
    assert scan(rig, e).status_code == 202
    assert scan(rig, e).status_code == 429                                  # too soon
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: None
    assert scan(rig, e).status_code == 503


def test_a_widened_role_cannot_be_scanned_and_nothing_is_queued_as_done(rig):
    e = rig.env()
    e.connect()
    rig.aws.sessions[e.arn].allowed.add("s3:PutObject")
    assert scan(rig, e).status_code == 202                                  # queued; the job refuses
    assert rows(rig.Session, m.WatchdogScan) == []
    assert rig.client.get("/security/aws", headers=e.admin).json()["status"] == "rejected"


def test_running_scan_blocks_another(rig):
    e = rig.env()
    e.connect()
    with rig.Session() as db:
        db.add(m.WatchdogScan(tenant_id=e.tid, status="running"))
        db.commit()
    assert scan(rig, e).status_code == 409


def test_filters_paging_and_validation(rig):
    e = rig.env()
    e.connect()
    rig.runner.results = [RawFinding(S3, f"b{i}", "us-east-1", "low", True) for i in range(5)]
    scan(rig, e)
    g = lambda **p: rig.client.get("/security/aws/findings", params=p, headers=e.admin)  # noqa: E731
    assert len(g(limit=2, offset=1).json()) == 2 and len(g(severity="high").json()) == 0
    for bad in ({"category": "x"}, {"severity": "x"}, {"status": "x"}, {"limit": 0}, {"limit": 500}, {"offset": -1}):
        assert g(**bad).status_code == 422
    assert g(status="resolved").json() == []


def test_acknowledge_is_audited_idempotent_and_survives_rescans(rig):
    e = rig.env()
    e.connect()
    rig.runner.results = [RawFinding(SG, "sg-1", "us-east-1", "high", True)]
    scan(rig, e)
    fid = rig.client.get("/security/aws/findings", params={"category": "security"}, headers=e.admin).json()[0]["id"]
    assert rig.client.post(f"/security/aws/findings/{fid}/acknowledge", headers=e.admin).json()["status"] == "acknowledged"
    rig.client.post(f"/security/aws/findings/{fid}/acknowledge", headers=e.admin)
    assert [a.event for a in rows(rig.Session, m.AuditLog)].count("watchdog.finding_acknowledged") == 1
    assert rig.client.post("/security/aws/findings/9999/acknowledge", headers=e.admin).status_code == 404


def test_regions_are_validated_stored_and_audited(rig):
    e = rig.env()
    assert e.connect(regions=["ap-south-1", "us-east-1", "ap-south-1"]).json()["regions"] == ["ap-south-1", "us-east-1"]
    for bad in (["EU"], ["us-east-1; ls"], ["us-east-1"] * 0 + [f"us-east-{i}" for i in range(1, 8)]):
        assert e.connect(regions=bad).status_code == 422
    assert e.connect().json()["regions"] == ["ap-south-1", "us-east-1"]       # omitted: unchanged
    e.connect(regions=["eu-west-1"])
    rig.runner.results = []
    scan(rig, e)
    assert rig.runner.calls[0][1] == ["eu-west-1"]
    assert "aws.regions_changed" in [a.event for a in rows(rig.Session, m.AuditLog)]


def test_permissions_and_module_gate_on_every_endpoint(rig):
    e = rig.env()
    e.connect()
    calls = [lambda h: rig.client.post("/security/aws/scan", headers=h),
             lambda h: rig.client.get("/security/aws/scans", headers=h),
             lambda h: rig.client.get("/security/aws/findings", headers=h),
             lambda h: rig.client.get("/security/aws/summary", headers=h),
             lambda h: rig.client.post("/security/aws/findings/1/acknowledge", headers=h)]
    off = rig.env("B", enable=False)
    for call in calls:
        assert call(e.emp).status_code == 403
        assert call(off.admin).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)


def test_tenant_isolation_of_scans_findings_and_summary(rig):
    a, b = rig.env("A"), rig.env("B")
    a.connect()
    b.connect()
    rig.runner.results = [RawFinding(SG, "sg-shared", "us-east-1", "high", True)]
    scan(rig, a)
    h = lambda e, path, **p: rig.client.get(path, params=p, headers=e.admin).json()  # noqa: E731
    assert len(h(a, "/security/aws/findings")) == 2 and h(b, "/security/aws/findings") == []
    assert h(b, "/security/aws/scans") == [] and h(b, "/security/aws/summary")["open_security"]["high"] == 0
    fid = h(a, "/security/aws/findings")[0]["id"]
    assert rig.client.post(f"/security/aws/findings/{fid}/acknowledge", headers=b.admin).status_code == 404
    assert rows(rig.Session, m.WatchdogFinding)[0].status == "new"
    assert {x.tenant_id for x in rows(rig.Session, m.SecurityAlert)} == {a.tid}


def test_nothing_sensitive_is_stored(rig):
    e = rig.env()
    e.connect()
    rig.runner.results = [RawFinding(SG, "sg-1", "us-east-1", "high", True)]
    scan(rig, e)
    blob = " ".join(f"{a.event} {a.detail}" for a in rows(rig.Session, m.AuditLog))
    blob += " ".join(str(vars(f)) for f in rows(rig.Session, m.WatchdogFinding)) + " ".join(x.subject + x.body for x in rows(rig.Session, m.OutboundMessage))
    for secret in ("AKIAFAKEFAKEFAKE", "fake-secret", "fake-token", rig.client.get("/security/aws", headers=e.admin).json()["external_id"]):
        assert secret not in blob
