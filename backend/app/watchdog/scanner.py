"""Security scan runner. The interface returns only what we keep: check id, resource id, region,
severity and a pass/fail. Prowler runs as a separate process with a scrubbed environment (just the
assumed-role credentials), in a throwaway directory, with a time limit; its raw output is parsed
and deleted, never stored or logged. Prowler's flags and output formats below were written from its
documentation and are NOT verified against a live run; the parser accepts the OCSF and the older
JSON shapes and ignores anything it does not recognise."""
import json
import os
import re
import shutil
import subprocess
import tempfile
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


class ScanRunner(Protocol):
    def run(self, env: dict[str, str], regions: list[str], checks: list[str]) -> list[RawFinding]: ...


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

    def run(self, env: dict[str, str], regions: list[str], checks: list[str]) -> list[RawFinding]:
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
