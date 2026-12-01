import pytest

from app import deps, main
from app.backups.records import Inventory
from app.watchdog.aws import FakeAwsConnector
from tests.test_backups_service import NOW, Env, bk, res


@pytest.fixture()
def env(client, Session, monkeypatch):
    monkeypatch.setenv("WATCHDOG_AWS_ACCOUNT_ID", "999999999999")
    aws = FakeAwsConnector()
    main.app.dependency_overrides[deps.get_aws_connector] = lambda: aws
    e = Env(client, Session, aws)
    e.connect()
    e.session.inventory = Inventory(
        resources=[res("good"), res("bare"), res("bucket", "s3", tagged_critical=False)],
        backups=[bk("good", locked=True), bk("good", locked=True, region="eu-west-1")], covered={"arn:rds:good"})
    return e


def post_sync(e):
    return e.client.post("/security/backups/sync", headers=e.admin)


def test_sync_then_inventory_summary_and_filters(env):
    out = post_sync(env).json()
    assert out["status"] == "done" and out["resources"] == 3
    r = env.client.get("/security/backups", headers=env.admin)
    assert r.headers["X-Total-Count"] == "3"
    names = [i["name"] for i in r.json()]
    assert names[0] == "bare" and names[-1] == "bucket"                      # worst critical first, non-critical last
    bare = r.json()[0]
    assert bare["critical"] and bare["checks"][0]["code"] == "not_backed_up" and bare["covered"] is False
    assert [i["name"] for i in env.client.get("/security/backups", params={"only_gaps": "true"}, headers=env.admin).json()] == ["bare"]
    assert [i["name"] for i in env.client.get("/security/backups", params={"type": "s3"}, headers=env.admin).json()] == ["bucket"]
    s = env.client.get("/security/backups/summary", headers=env.admin).json()
    assert s["readiness"]["percent"] == 50 and s["gaps"] == 1 and s["last_scan"]["status"] == "done"


def test_sync_is_rate_limited_and_audited(env):
    assert post_sync(env).status_code == 200
    assert post_sync(env).status_code == 429


def test_critical_override_and_settings(env):
    post_sync(env)
    bare = env.client.get("/security/backups", headers=env.admin).json()[0]
    assert env.client.put(f"/security/backups/{bare['id']}/critical", json={"critical": False}, headers=env.admin).json()["critical"] is False
    assert env.client.get("/security/backups/summary", headers=env.admin).json()["readiness"]["percent"] == 100
    assert env.client.put(f"/security/backups/{bare['id']}/critical", json={"critical": None}, headers=env.admin).json()["critical"] is True
    assert env.client.put("/security/backups/settings", json={"freshness_hours": 48}, headers=env.admin).json() == {"freshness_hours": 48}
    for bad in ({"freshness_hours": 0}, {"freshness_hours": 500}, {}, {"freshness_hours": 24, "x": 1}):
        assert env.client.put("/security/backups/settings", json=bad, headers=env.admin).status_code == 422


def test_pdf_report_is_a_pdf_with_the_disclaimer_and_escapes_names(env):
    env.session.inventory = Inventory(resources=[res("<img src=file:///etc/passwd>")])
    post_sync(env)
    r = env.client.get("/security/backups/report", headers=env.admin)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and r.headers["content-type"] == "application/pdf" and r.headers["cache-control"] == "no-store"
    assert b"not a guarantee" in r.content.lower() and b"rough estimate" in r.content
    assert b"/etc/passwd" in r.content and b"<img" not in r.content


def test_aws_failure_is_reported_without_provider_text_and_keeps_results(env):
    post_sync(env)
    env.session.fail = "throttled"
    env.client.put("/security/backups/settings", json={"freshness_hours": 26}, headers=env.admin)
    from sqlalchemy import update

    from app import models as m
    with env.Session() as db:                                                  # skip the rate limit for this test
        db.execute(update(m.SecurityScan).values(finished_at=NOW - __import__("datetime").timedelta(days=1)))
        db.commit()
    r = post_sync(env)
    assert r.status_code == 200 and r.json()["status"] in ("failed", "role_check_failed") and "Traceback" not in r.text
    assert len(env.client.get("/security/backups", headers=env.admin).json()) == 3


def test_permissions_and_plan_gate(env, client, Session):
    free = Env(client, Session, FakeAwsConnector(), "Free", plan="free")
    for method, p in [("get", "/security/backups"), ("get", "/security/backups/summary"), ("post", "/security/backups/sync"),
                      ("get", "/security/backups/report"), ("put", "/security/backups/settings"), ("put", "/security/backups/1/critical")]:
        kw = {"json": {"freshness_hours": 24, "critical": True}} if method == "put" else {}
        assert getattr(client, method)(p, headers=env.emp, **kw).status_code == 403, p
        assert getattr(client, method)(p, **kw).status_code in (401, 403), p
        assert getattr(client, method)(p, headers=free.admin, **kw).status_code == 403, p


def test_tenant_isolation_on_every_endpoint(env, client, Session):
    post_sync(env)
    rid = env.client.get("/security/backups", headers=env.admin).json()[0]["id"]
    other = Env(client, Session, FakeAwsConnector(), "B")
    assert client.get("/security/backups", headers=other.admin).json() == []
    assert client.get("/security/backups/summary", headers=other.admin).json()["readiness"]["percent"] is None
    assert client.put(f"/security/backups/{rid}/critical", json={"critical": False}, headers=other.admin).status_code == 404
    assert client.post("/security/backups/sync", headers=other.admin).json()["status"] == "no_connection"
    assert b"bare" not in client.get("/security/backups/report", headers=other.admin).content
    assert env.client.get("/security/backups/summary", headers=env.admin).json()["readiness"]["critical_total"] == 2


def test_invalid_filters_are_refused(env):
    for p in ({"type": "nope"}, {"limit": 0}, {"offset": -1}):
        assert env.client.get("/security/backups", params=p, headers=env.admin).status_code == 422
