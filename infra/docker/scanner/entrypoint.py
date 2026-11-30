"""Scanner task entrypoint: run Prowler against one customer role and upload the single result file.

Inputs come from container environment overrides set by the worker (SCAN_ROLE_ARN, SCAN_EXTERNAL_ID,
SCAN_REGIONS, SCAN_CHECKS, SCAN_BUCKET, SCAN_KEY). Everything is validated before it reaches a command
line. This task has no database or application secrets; its own role can only assume customer
read-only roles and write the result object. Prowler's flags are from its documentation and have not
been run against a live Prowler; pin and test the version you ship."""
import glob
import os
import re
import subprocess
import sys

ROLE_ARN = re.compile(r"^arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
CHECK = re.compile(r"^[a-z0-9_]{1,120}$")
EXTERNAL_ID = re.compile(r"^[A-Za-z0-9+=,.@:/_-]{16,1224}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}$")
KEY = re.compile(r"^scans/[0-9a-f]{32}\.json$")


class Invalid(Exception):
    pass


def build_command(env: dict[str, str], out_dir: str) -> list[str]:
    role, ext = env.get("SCAN_ROLE_ARN", ""), env.get("SCAN_EXTERNAL_ID", "")
    regions = [r for r in env.get("SCAN_REGIONS", "").split(",") if r]
    checks = [c for c in env.get("SCAN_CHECKS", "").split(",") if c]
    if not ROLE_ARN.match(role) or not EXTERNAL_ID.match(ext) or not regions or not checks:
        raise Invalid("input")
    if not all(REGION.match(r) for r in regions) or not all(CHECK.match(c) for c in checks):
        raise Invalid("input")
    return ["prowler", "aws", "--no-banner", "--role", role, "--external-id", ext, "--output-formats", "json-ocsf",
            "--output-directory", out_dir, "--output-filename", "out", "--region", *regions, "--checks", *checks]


def find_output(out_dir: str) -> str | None:
    hits = sorted(glob.glob(os.path.join(out_dir, "**", "*.json"), recursive=True))
    return hits[0] if hits else None


def main(env=None, run=subprocess.run, s3=None, out_dir="/tmp/out") -> int:
    env = dict(os.environ if env is None else env)
    bucket, key = env.get("SCAN_BUCKET", ""), env.get("SCAN_KEY", "")
    try:
        if not BUCKET.match(bucket) or not KEY.match(key):
            raise Invalid("target")
        cmd = build_command(env, out_dir)
    except Invalid:
        print("invalid scan request", file=sys.stderr)
        return 2
    os.makedirs(out_dir, exist_ok=True)
    # Prowler exits non-zero when it finds problems, so success is judged by the output file.
    run(cmd, env={k: v for k, v in env.items() if k.startswith("AWS_") or k in ("PATH", "HOME", "LANG")}, check=False,
        capture_output=True)
    path = find_output(out_dir)
    if path is None:
        print("scanner produced no output", file=sys.stderr)
        return 1
    if s3 is None:
        import boto3
        s3 = boto3.client("s3")
    with open(path, "rb") as f:
        s3.put_object(Bucket=bucket, Key=key, Body=f.read())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
