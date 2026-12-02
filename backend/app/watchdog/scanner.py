"""Security scan runner. The interface returns only what we keep: check id, resource id, region,
severity and a pass/fail. Prowler runs as a separate process with a scrubbed environment (just the
assumed-role credentials), in a throwaway directory, with a time limit; its raw output is parsed
and deleted, never stored or logged. Prowler's flags and output formats below were written from its
documentation and are NOT verified against a live run; the parser accepts the OCSF and the older
JSON shapes and ignores anything it does not recognise."""
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import Protocol

REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
MAX_OUTPUT_BYTES = 50_000_000
SEVERITIES = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}   # informational: dropped


class ScanError(Exception):
    """reason: runner_unavailable | timeout | runner_failed | invalid_output"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class RawFinding:
    check_id: str
    resource: str
    region: str
    severity: str          # high | medium | low
    failed: bool
    category: str = "security"          # security | cost
    saving_cents: int | None = None     # cost findings: rough monthly estimate
    currency: str = "USD"               # currency of saving_cents
    account_ref: str = ""               # which account / subscription / project the finding is in


@dataclass(frozen=True)
class ScanTarget:
    """Which customer role to scan. Runners that start their own container hand this to it so the
    container assumes the role itself; the external id is not shown in logs or reprs."""
    role_arn: str
    external_id: str

    def __repr__(self) -> str:
        return f"ScanTarget(role_arn={self.role_arn!r})"


class ScanRunner(Protocol):
    def run(self, env: dict[str, str], regions: list[str], checks: list[str],
            target: ScanTarget | None = None) -> list[RawFinding]: ...


def _clip(v: object, n: int) -> str:
    return v.strip()[:n] if isinstance(v, str) else ""


def parse_prowler(text: str) -> list[RawFinding]:
    """Accepts a JSON array (OCSF or the older Prowler JSON) or JSON lines. Unknown shapes are
    skipped one record at a time; a file that is not JSON at all is an error."""
    try:
        data = json.loads(text)
    except ValueError:
        data = []
        for line in text.splitlines():
            if line.strip():
                try:
                    data.append(json.loads(line))
                except ValueError:
                    raise ScanError("invalid_output") from None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ScanError("invalid_output")
    out: list[RawFinding] = []
    for r in data:
        if not isinstance(r, dict):
            continue
        meta = r.get("metadata") if isinstance(r.get("metadata"), dict) else {}
        check = _clip(meta.get("event_code") or r.get("CheckID") or r.get("check_id"), 120)
        status = _clip(r.get("status_code") or r.get("Status") or r.get("status"), 20).upper()
        sev = SEVERITIES.get(_clip(r.get("severity") or r.get("Severity"), 20).lower())
        res = r.get("resources")
        res = res[0] if isinstance(res, list) and res and isinstance(res[0], dict) else {}
        resource = _clip(res.get("uid") or res.get("name") or r.get("ResourceId") or r.get("resource_id"), 300)
        cloud = r.get("cloud")
        cloud = cloud if isinstance(cloud, dict) else {}
        region = _clip(res.get("region") or cloud.get("region") or r.get("Region") or r.get("region"), 30)
        if not check or status not in ("FAIL", "PASS") or sev is None or not resource:
            continue
        out.append(RawFinding(check, resource, region, sev, status == "FAIL"))
    return out


class ProwlerRunner:
    def __init__(self, binary: str | None = None, timeout: int | None = None):
        self._bin = binary or os.environ.get("PROWLER_BIN", "prowler")
        self._timeout = timeout or int(os.environ.get("WATCHDOG_SCAN_TIMEOUT", "1200"))

    def run(self, env: dict[str, str], regions: list[str], checks: list[str],
            target: ScanTarget | None = None) -> list[RawFinding]:
        if not all(REGION_RE.match(r) for r in regions) or not all(re.fullmatch(r"[a-z0-9_]{1,120}", c) for c in checks):
            raise ScanError("runner_failed")
        exe = shutil.which(self._bin)
        if exe is None:
            raise ScanError("runner_unavailable")
        work = tempfile.mkdtemp(prefix="watchdog-")
        try:
            clean = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": work, "LANG": "C.UTF-8",
                     **{k: v for k, v in env.items() if k.startswith("AWS_")}}
            cmd = [exe, "aws", "--no-banner", "--output-formats", "json-ocsf", "--output-directory", work,
                   "--output-filename", "out", "--region", *regions, "--checks", *checks]
            try:
                subprocess.run(cmd, env=clean, cwd=work, capture_output=True, timeout=self._timeout, check=False)
            except subprocess.TimeoutExpired:
                raise ScanError("timeout") from None
            except OSError:
                raise ScanError("runner_unavailable") from None
            path = next((os.path.join(work, f) for f in sorted(os.listdir(work)) if f.endswith(".json") or f.endswith(".ocsf.json")), None)
            if path is None:
                raise ScanError("runner_failed")           # Prowler exits non-zero when it finds failures, so judge by output
            if os.path.getsize(path) > MAX_OUTPUT_BYTES:
                raise ScanError("invalid_output")
            with open(path, encoding="utf-8") as f:
                return parse_prowler(f.read())
        finally:
            shutil.rmtree(work, ignore_errors=True)


ROLE_ARN_RE = re.compile(r"^arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")


class EcsScanRunner:
    """Runs each scan in its own Fargate task (the watchdog-scanner image): Prowler only, no database,
    no application secrets. The task assumes the customer's read-only role itself and writes one result
    file to the hand-off bucket, which we read and delete. Written from the ECS and S3 API documentation
    and tested against botocore stubs, never against a real cluster."""

    def __init__(self, cluster: str, task_definition: str, subnets: list[str], security_group: str, bucket: str,
                 ecs=None, s3=None, poll_seconds: float = 10.0, timeout_seconds: int | None = None,
                 sleep=time.sleep, clock=time.monotonic):
        self._cluster, self._task_def, self._subnets, self._sg, self._bucket = cluster, task_definition, subnets, security_group, bucket
        self._ecs, self._s3 = ecs, s3
        self._poll, self._sleep, self._clock = poll_seconds, sleep, clock
        self._timeout = timeout_seconds or int(os.environ.get("WATCHDOG_SCAN_TIMEOUT", "1200"))

    @classmethod
    def from_env(cls) -> "EcsScanRunner":
        e = os.environ
        return cls(e["WATCHDOG_ECS_CLUSTER"], e["WATCHDOG_SCANNER_TASK"], [x for x in e["WATCHDOG_SCANNER_SUBNETS"].split(",") if x],
                   e["WATCHDOG_SCANNER_SECURITY_GROUP"], e["WATCHDOG_RESULTS_BUCKET"])

    def _clients(self):
        if self._ecs is None or self._s3 is None:
            import boto3
            from botocore.config import Config
            cfg = Config(connect_timeout=5, read_timeout=30, retries={"max_attempts": 3, "mode": "standard"})
            self._ecs = self._ecs or boto3.client("ecs", config=cfg)
            self._s3 = self._s3 or boto3.client("s3", config=cfg)
        return self._ecs, self._s3

    def run(self, env, regions, checks, target=None):
        if (target is None or not ROLE_ARN_RE.match(target.role_arn) or not all(REGION_RE.match(r) for r in regions)
                or not all(re.fullmatch(r"[a-z0-9_]{1,120}", c) for c in checks)):
            raise ScanError("runner_failed")
        ecs, s3 = self._clients()
        key = f"scans/{secrets.token_hex(16)}.json"
        overrides = {"containerOverrides": [{"name": "scanner", "environment": [
            {"name": "SCAN_ROLE_ARN", "value": target.role_arn}, {"name": "SCAN_EXTERNAL_ID", "value": target.external_id},
            {"name": "SCAN_REGIONS", "value": ",".join(regions)}, {"name": "SCAN_CHECKS", "value": ",".join(checks)},
            {"name": "SCAN_BUCKET", "value": self._bucket}, {"name": "SCAN_KEY", "value": key}]}]}
        try:
            r = ecs.run_task(cluster=self._cluster, taskDefinition=self._task_def, launchType="FARGATE", count=1, startedBy="watchdog",
                             networkConfiguration={"awsvpcConfiguration": {"subnets": self._subnets, "securityGroups": [self._sg], "assignPublicIp": "DISABLED"}},
                             overrides=overrides)
            if r.get("failures") or not r.get("tasks"):
                raise ScanError("runner_unavailable")
            arn = r["tasks"][0]["taskArn"]
        except ScanError:
            raise
        except Exception:  # noqa: BLE001 - reason code only; botocore text can contain ARNs and request ids
            raise ScanError("runner_unavailable") from None
        self._wait(ecs, arn)
        try:
            body = s3.get_object(Bucket=self._bucket, Key=key)
            if body.get("ContentLength", 0) > MAX_OUTPUT_BYTES:
                raise ScanError("invalid_output")
            text = body["Body"].read(MAX_OUTPUT_BYTES + 1).decode("utf-8")
        except ScanError:
            raise
        except UnicodeDecodeError:
            raise ScanError("invalid_output") from None
        except Exception:  # noqa: BLE001
            raise ScanError("runner_failed") from None
        finally:
            try:
                s3.delete_object(Bucket=self._bucket, Key=key)
            except Exception:  # noqa: BLE001 - the bucket also expires objects after a day
                pass
        return parse_prowler(text)

    def _wait(self, ecs, arn: str) -> None:
        deadline = self._clock() + self._timeout
        while True:
            try:
                t = ecs.describe_tasks(cluster=self._cluster, tasks=[arn])["tasks"][0]
            except Exception:  # noqa: BLE001
                raise ScanError("runner_unavailable") from None
            if t.get("lastStatus") == "STOPPED":
                codes = [c.get("exitCode") for c in t.get("containers", []) if c.get("name") == "scanner"]
                if codes != [0]:
                    raise ScanError("runner_failed")
                return
            if self._clock() >= deadline:
                try:
                    ecs.stop_task(cluster=self._cluster, task=arn, reason="scan timeout")
                except Exception:  # noqa: BLE001
                    pass
                raise ScanError("timeout")
            self._sleep(self._poll)
