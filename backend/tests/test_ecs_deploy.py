import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("ecs_deploy", Path(__file__).resolve().parents[2] / "infra/scripts/ecs_deploy.py")
dep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dep)

DIGEST = "sha256:" + "a" * 64
IMAGES = {k: f"123.dkr.ecr.ap-south-1.amazonaws.com/it-helpdesk-staging/{k}@{DIGEST}" for k in ("api", "web", "slack-bot", "teams-bot", "watchdog-scanner")}
NAME = "it-helpdesk-staging"


class FakeEcs:
    """Just enough of ECS to see what a deploy does and in what order."""

    def __init__(self):
        self.events: list[str] = []
        self.registered: dict[str, dict] = {}
        self.service_td: dict[str, str] = {}
        self.migration_exit = 0
        self.migration_never_stops = False
        self.run_failures: list = []
        self.rollback: set[str] = set()
        self.rollout = "COMPLETED"
        self.running = 2
        self.polls = 0

    def describe_task_definition(self, taskDefinition):
        family = taskDefinition
        container = family.rsplit("-", 1)[-1]
        return {"taskDefinition": {
            "family": family, "taskDefinitionArn": f"arn:old/{family}:1", "revision": 1, "status": "ACTIVE", "registeredAt": "x",
            "compatibilities": ["FARGATE"], "requiresAttributes": [], "taskRoleArn": "arn:role/task", "executionRoleArn": "arn:role/exec",
            "networkMode": "awsvpc", "cpu": "512", "memory": "1024", "requiresCompatibilities": ["FARGATE"], "volumes": [],
            "runtimePlatform": {"operatingSystemFamily": "LINUX"},
            "containerDefinitions": [{"name": container, "image": "old", "secrets": [{"name": "X", "valueFrom": "arn:secret"}]}]}}

    def register_task_definition(self, **spec):
        arn = f"arn:new/{spec['family']}:2"
        self.registered[spec["family"]] = spec
        self.events.append(f"register {spec['family']}")
        return {"taskDefinition": {"taskDefinitionArn": arn}}

    def run_task(self, **kw):
        self.events.append("migrate")
        self.migration_cmd = kw["overrides"]["containerOverrides"][0]["command"]
        self.migration_td = kw["taskDefinition"]
        return {"tasks": [] if self.run_failures else [{"taskArn": "arn:task/1"}], "failures": self.run_failures}

    def describe_tasks(self, cluster, tasks):
        self.polls += 1
        if self.migration_never_stops:
            return {"tasks": [{"lastStatus": "RUNNING", "containers": []}]}
        return {"tasks": [{"lastStatus": "STOPPED", "containers": [{"name": "jobs", "exitCode": self.migration_exit}]}]}

    def stop_task(self, **kw):
        self.events.append("stop migration")

    def update_service(self, cluster, service, taskDefinition, forceNewDeployment):
        self.events.append(f"update {service}")
        self.service_td[service] = taskDefinition

    def describe_services(self, cluster, services):
        svc = services[0]
        td = f"arn:old/{svc}:1" if svc in self.rollback else self.service_td[svc]
        return {"services": [{"deployments": [{"status": "PRIMARY", "taskDefinition": td, "rolloutState": self.rollout}],
                              "runningCount": self.running, "desiredCount": 2}]}


class FakeRds:
    def __init__(self, status="available"):
        self.status, self.created = status, []

    def create_db_snapshot(self, **kw):
        self.created.append(kw)

    def describe_db_snapshots(self, DBSnapshotIdentifier):
        return {"DBSnapshots": [{"Status": self.status}]}


def run(ecs, rds=None, **kw):
    args = dict(name=NAME, images=IMAGES, subnets=["subnet-1"], security_group="sg-1", db_identifier=None, snapshot_label="t", smoke_url=None, sleep=lambda s: None)
    return dep.deploy(ecs, rds, **{**args, **kw})


def test_images_must_be_digests():
    dep.check_images(IMAGES)
    for bad in ({**IMAGES, "api": "repo/api:latest"}, {k: v for k, v in IMAGES.items() if k != "web"}):
        with pytest.raises(dep.DeployError):
            dep.check_images(bad)


def test_a_new_revision_changes_only_the_image_and_drops_read_only_fields():
    ecs = FakeEcs()
    arn = dep.new_revision(ecs, f"{NAME}-api", "api", IMAGES["api"])
    spec = ecs.registered[f"{NAME}-api"]
    assert arn.endswith(":2") and spec["containerDefinitions"][0]["image"] == IMAGES["api"]
    assert spec["containerDefinitions"][0]["secrets"] == [{"name": "X", "valueFrom": "arn:secret"}] and spec["taskRoleArn"] == "arn:role/task"
    assert not ({"revision", "status", "registeredAt", "taskDefinitionArn", "compatibilities", "requiresAttributes"} & set(spec))
    with pytest.raises(dep.DeployError):
        dep.new_revision(ecs, f"{NAME}-api", "nope", IMAGES["api"])


def test_the_full_order_is_register_then_migrate_then_update_and_the_worker_runs_the_api_image():
    ecs = FakeEcs()
    out = run(ecs)
    ev = ecs.events
    assert ev.index("migrate") > max(i for i, e in enumerate(ev) if e.startswith("register"))
    assert ev.index("migrate") < min(i for i, e in enumerate(ev) if e.startswith("update"))
    assert set(out["services"]) == {"api", "worker", "web", "slack", "teams"}
    assert ecs.registered[f"{NAME}-worker"]["containerDefinitions"][0]["image"] == IMAGES["api"]
    assert ecs.registered[f"{NAME}-slack"]["containerDefinitions"][0]["image"] == IMAGES["slack-bot"]
    assert ecs.registered[f"{NAME}-scanner"]["containerDefinitions"][0]["image"] == IMAGES["watchdog-scanner"]
    assert ecs.migration_cmd == ["alembic", "upgrade", "head"] and ecs.migration_td == "arn:new/it-helpdesk-staging-jobs:2"


def test_a_failed_migration_stops_the_deploy_before_any_service_changes():
    ecs = FakeEcs()
    ecs.migration_exit = 1
    with pytest.raises(dep.DeployError, match="no service was changed"):
        run(ecs)
    assert not any(e.startswith("update") for e in ecs.events)


def test_a_migration_that_cannot_start_or_never_finishes_changes_nothing():
    ecs = FakeEcs()
    ecs.run_failures = [{"reason": "capacity"}]
    with pytest.raises(dep.DeployError):
        run(ecs)
    ecs = FakeEcs()
    ecs.migration_never_stops = True
    with pytest.raises(dep.DeployError, match="timed out"):
        dep.run_migration(ecs, "c", "arn:td", ["s"], "sg", sleep=lambda s: None, timeout=30)
    assert "stop migration" in ecs.events and not any(e.startswith("update") for e in ecs.events)


def test_production_snapshots_before_migrating_and_a_failed_snapshot_stops_everything():
    ecs, rds = FakeEcs(), FakeRds()
    run(ecs, rds, db_identifier=f"{NAME}-db", snapshot_label="abc123")
    assert rds.created == [{"DBInstanceIdentifier": f"{NAME}-db", "DBSnapshotIdentifier": f"{NAME}-db-predeploy-abc123"}]
    ecs2 = FakeEcs()
    with pytest.raises(dep.DeployError, match="snapshot failed"):
        run(ecs2, FakeRds("failed"), db_identifier=f"{NAME}-db")
    assert "migrate" not in ecs2.events and not any(e.startswith("update") for e in ecs2.events)


def test_a_service_that_rolled_itself_back_fails_the_deploy():
    ecs = FakeEcs()
    ecs.rollback = {"web"}
    with pytest.raises(dep.DeployError, match="web: the deployment rolled back"):
        run(ecs)


def test_failed_or_never_stable_rollouts_fail_the_deploy():
    ecs = FakeEcs()
    ecs.rollout = "FAILED"
    with pytest.raises(dep.DeployError, match="failed"):
        run(ecs)
    ecs = FakeEcs()
    ecs.rollout = "IN_PROGRESS"
    with pytest.raises(dep.DeployError, match="did not become stable"):
        dep.update_services(ecs, "c", {"api": "arn:new/api:2"}, sleep=lambda s: None, timeout=30)
    ecs = FakeEcs()
    ecs.running = 1
    with pytest.raises(dep.DeployError, match="did not become stable"):
        dep.update_services(ecs, "c", {"api": "arn:new/api:2"}, sleep=lambda s: None, timeout=30)


class Resp:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_smoke_test_needs_https_and_a_200():
    dep.smoke("https://app.example.com/login", opener=lambda url, timeout: Resp(200))
    with pytest.raises(dep.DeployError):
        dep.smoke("http://app.example.com/login", opener=lambda url, timeout: Resp(200))
    with pytest.raises(dep.DeployError, match="500"):
        dep.smoke("https://app.example.com/login", opener=lambda url, timeout: Resp(500))

    def boom(url, timeout):
        raise OSError("connection refused to 10.0.0.5")
    with pytest.raises(dep.DeployError) as e:
        dep.smoke("https://app.example.com/login", opener=boom)
    assert "10.0.0.5" not in str(e.value)


def test_a_failing_smoke_test_fails_the_deploy_after_the_services_updated():
    ecs = FakeEcs()
    with pytest.raises(dep.DeployError):
        run(ecs, smoke_url="https://app.example.com/login", opener=lambda url, timeout: Resp(502))
