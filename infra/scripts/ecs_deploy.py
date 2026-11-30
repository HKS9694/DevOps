#!/usr/bin/env python3
"""Deploy one environment from image digests. Used by the GitHub Actions deploy workflow.

Order of operations (each step stops the deploy on failure, so the running version is never left
half-changed):
  1. register new task definition revisions that point at the given image digests
  2. (production) take an RDS snapshot
  3. run database migrations as a one-off task with the NEW image; abort if it fails.
     Migrations must be backward compatible with the previous release (expand, then contract), so a
     rollback never needs a down-migration
  4. update the services and wait for them to become stable
  5. fail if a service rolled itself back (deployment circuit breaker) or the smoke test fails

Usage: ecs_deploy.py --name it-helpdesk-staging --region ap-south-1 --images images.json
                     [--snapshot] [--smoke-url https://app.example.com/login]
images.json maps api, web, slack-bot, teams-bot, watchdog-scanner to "registry/repo@sha256:...".
"""
import argparse
import json
import sys
import time
import urllib.request

# service name -> (task definition family suffix, container name, image key)
SERVICES = {
    "api": ("api", "api", "api"), "worker": ("worker", "worker", "api"), "web": ("web", "web", "web"),
    "slack": ("slack", "slack", "slack-bot"), "teams": ("teams", "teams", "teams-bot"),
}
# one-off task definitions (not services)
ONE_OFF = {"jobs": ("jobs", "api"), "scanner": ("scanner", "watchdog-scanner")}
REGISTER_FIELDS = ["family", "taskRoleArn", "executionRoleArn", "networkMode", "containerDefinitions", "volumes", "requiresCompatibilities",
                   "cpu", "memory", "runtimePlatform", "placementConstraints"]


class DeployError(Exception):
    pass


def check_images(images: dict) -> None:
    for key in ("api", "web", "slack-bot", "teams-bot", "watchdog-scanner"):
        ref = images.get(key, "")
        if "@sha256:" not in ref:
            raise DeployError(f"{key}: deploy by digest (registry/repo@sha256:...), not by tag")


def new_revision(ecs, family: str, container: str, image: str) -> str:
    """Registers a copy of the current task definition with one container's image replaced."""
    current = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    spec = {k: current[k] for k in REGISTER_FIELDS if k in current}
    found = False
    for c in spec["containerDefinitions"]:
        if c["name"] == container:
            c["image"], found = image, True
    if not found:
        raise DeployError(f"{family}: container {container} not found")
    return ecs.register_task_definition(**spec)["taskDefinition"]["taskDefinitionArn"]


def run_migration(ecs, cluster: str, jobs_arn: str, subnets: list[str], security_group: str, sleep=time.sleep, timeout: int = 900) -> None:
    r = ecs.run_task(cluster=cluster, taskDefinition=jobs_arn, launchType="FARGATE", count=1, startedBy="deploy-migrate",
                     networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [security_group], "assignPublicIP": "DISABLED"}},
                     overrides={"containerOverrides": [{"name": "jobs", "command": ["alembic", "upgrade", "head"]}]})
    if r.get("failures") or not r.get("tasks"):
        raise DeployError("could not start the migration task")
    arn, waited = r["tasks"][0]["taskArn"], 0
    while True:
        t = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0]
        if t["lastStatus"] == "STOPPED":
            code = next((c.get("exitCode") for c in t["containers"] if c["name"] == "jobs"), None)
            if code != 0:
                raise DeployError(f"migration failed (exit code {code}); no service was changed")
            return
        if waited >= timeout:
            ecs.stop_task(cluster=cluster, task=arn, reason="migration timeout")
            raise DeployError("migration timed out; no service was changed")
        sleep(10)
        waited += 10


def snapshot_database(rds, identifier: str, label: str, sleep=time.sleep, timeout: int = 3600) -> str:
    snap = f"{identifier}-predeploy-{label}"[:255]
    rds.create_db_snapshot(DBInstanceIdentifier=identifier, DBSnapshotIdentifier=snap)
    waited = 0
    while waited < timeout:
        s = rds.describe_db_snapshots(DBSnapshotIdentifier=snap)["DBSnapshots"][0]["Status"]
        if s == "available":
            return snap
        if s == "failed":
            raise DeployError("database snapshot failed; nothing was deployed")
        sleep(20)
        waited += 20
    raise DeployError("database snapshot timed out; nothing was deployed")


def update_services(ecs, cluster: str, arns: dict[str, str], sleep=time.sleep, timeout: int = 1200) -> None:
    for svc, arn in arns.items():
        ecs.update_service(cluster=cluster, service=svc, taskDefinition=arn, forceNewDeployment=True)
    for svc, arn in arns.items():
        waited = 0
        while True:
            d = ecs.describe_services(cluster=cluster, services=[svc])["services"][0]
            primary = next((x for x in d["deployments"] if x["status"] == "PRIMARY"), None)
            if primary is None:
                raise DeployError(f"{svc}: no primary deployment")
            if primary["taskDefinition"] != arn:
                raise DeployError(f"{svc}: the deployment rolled back to {primary['taskDefinition'].rsplit('/', 1)[-1]}")
            if len(d["deployments"]) == 1 and primary.get("rolloutState") == "COMPLETED" and d["runningCount"] >= d["desiredCount"]:
                break
            if primary.get("rolloutState") == "FAILED":
                raise DeployError(f"{svc}: the deployment failed")
            if waited >= timeout:
                raise DeployError(f"{svc}: did not become stable in time")
            sleep(15)
            waited += 15


def smoke(url: str, opener=urllib.request.urlopen) -> None:
    if not url.startswith("https://"):
        raise DeployError("smoke test URL must be https")
    try:
        with opener(url, timeout=15) as r:
            if r.status != 200:
                raise DeployError(f"smoke test: {r.status}")
    except DeployError:
        raise
    except Exception as e:  # noqa: BLE001
        raise DeployError(f"smoke test failed: {type(e).__name__}") from None


def deploy(ecs, rds, *, name: str, images: dict, subnets: list[str], security_group: str, db_identifier: str | None, snapshot_label: str,
           smoke_url: str | None, sleep=time.sleep, opener=urllib.request.urlopen) -> dict:
    check_images(images)
    cluster = f"{name}-cluster"
    arns = {svc: new_revision(ecs, f"{name}-{fam}", container, images[img]) for svc, (fam, container, img) in SERVICES.items()}
    one_off = {k: new_revision(ecs, f"{name}-{fam}", k, images[img]) for k, (fam, img) in ONE_OFF.items()}
    if db_identifier:
        snapshot_database(rds, db_identifier, snapshot_label, sleep)
    run_migration(ecs, cluster, one_off["jobs"], subnets, security_group, sleep)
    update_services(ecs, cluster, arns, sleep)
    if smoke_url:
        smoke(smoke_url, opener)
    return {"services": arns, "one_off": one_off}


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True)
    p.add_argument("--region", required=True)
    p.add_argument("--images", required=True)
    p.add_argument("--snapshot", action="store_true")
    p.add_argument("--smoke-url")
    p.add_argument("--label", default=time.strftime("%Y%m%d%H%M%S"))
    a = p.parse_args(argv)
    import boto3
    ecs, rds = boto3.client("ecs", region_name=a.region), boto3.client("rds", region_name=a.region)
    with open(a.images) as f:
        images = json.load(f)
    # Network settings for the migration task come from the running API service, so they cannot drift.
    svc = ecs.describe_services(cluster=f"{a.name}-cluster", services=["api"])["services"][0]
    net = svc["networkConfiguration"]["awsvpcConfiguration"]
    try:
        out = deploy(ecs, rds, name=a.name, images=images, subnets=net["subnets"], security_group=net["securityGroups"][0],
                     db_identifier=f"{a.name}-db" if a.snapshot else None, snapshot_label=a.label, smoke_url=a.smoke_url)
    except DeployError as e:
        print(f"DEPLOY FAILED: {e}", file=sys.stderr)
        return 1
    print(json.dumps({k: list(v) for k, v in out.items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
