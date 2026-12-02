"""Scanner task entrypoint: run Prowler against one customer account and upload the single result file.

AWS (default): inputs come from container environment overrides set by the worker (SCAN_ROLE_ARN,
SCAN_EXTERNAL_ID, SCAN_REGIONS, SCAN_CHECKS, SCAN_BUCKET, SCAN_KEY).
Azure (SCAN_PROVIDER=azure): the customer app's client secret is NOT in the environment. The worker leaves it in one
short-lived object (SCAN_INPUT_KEY) in the hand-off bucket; this task reads it, deletes that exact version at once, and
passes it only to the Prowler process. Everything is validated before it reaches a command line.
This task has no database or application secrets; its own role can assume customer read-only roles, read and remove its
own input object, and write the result object. Prowler's flags are from its documentation and have not been run against
a live Prowler; pin and test the version you ship."""
import glob
import json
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
INPUT_KEY = re.compile(r"^inputs/[0-9a-f]{32}\.json$")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")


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


def build_azure(payload: dict, out_dir: str) -> tuple[list[str], dict[str, str]]:
    """The Prowler command and the only environment it gets, from the (already deleted) input object."""
    try:
        directory, client, secret = payload["directory_id"], payload["client_id"], payload["client_secret"]
        subs, checks = payload["subscription_ids"], payload["checks"]
    except (KeyError, TypeError):
        raise Invalid("input") from None
    ok = (isinstance(directory, str) and (GUID.match(directory) or DOMAIN.match(directory)) and isinstance(client, str) and GUID.match(client)
          and isinstance(secret, str) and 1 <= len(secret) <= 400 and isinstance(subs, list) and 1 <= len(subs) <= 5
          and all(isinstance(x, str) and GUID.match(x) for x in subs) and isinstance(checks, list) and 1 <= len(checks) <= 200
          and all(isinstance(c, str) and CHECK.match(c) for c in checks))
    if not ok:
        raise Invalid("input")
    cmd = ["prowler", "azure", "--sp-env-auth", "--no-banner", "--subscription-ids", *subs, "--output-formats", "json-ocsf",
           "--output-directory", out_dir, "--output-filename", "out", "--checks", *checks]
    return cmd, {"AZURE_TENANT_ID": directory, "AZURE_CLIENT_ID": client, "AZURE_CLIENT_SECRET": secret}


def take_input(s3, bucket: str, key: str) -> dict:
    """Reads the input object and removes that exact version before anything else happens. If it cannot be removed
    the scan still runs (the bucket expires objects after a day) but we say so, without printing any content."""
    obj = s3.get_object(Bucket=bucket, Key=key)
    raw = obj["Body"].read(100_000)
    try:
        s3.delete_object(Bucket=bucket, Key=key, **({"VersionId": obj["VersionId"]} if obj.get("VersionId") else {}))
    except Exception:  # noqa: BLE001
        print("could not remove the input object", file=sys.stderr)
    try:
        data = json.loads(raw)
    except ValueError:
        raise Invalid("input") from None
    return data if isinstance(data, dict) else {}


def find_output(out_dir: str) -> str | None:
    hits = sorted(glob.glob(os.path.join(out_dir, "**", "*.json"), recursive=True))
    return hits[0] if hits else None


def main(env=None, run=subprocess.run, s3=None, out_dir="/tmp/out") -> int:
    env = dict(os.environ if env is None else env)
    bucket, key = env.get("SCAN_BUCKET", ""), env.get("SCAN_KEY", "")
    azure = env.get("SCAN_PROVIDER", "aws") == "azure"
    child_env: dict[str, str] = {}
    try:
        if not BUCKET.match(bucket) or not KEY.match(key):
            raise Invalid("target")
        if azure:
            input_key = env.get("SCAN_INPUT_KEY", "")
            if not INPUT_KEY.match(input_key):
                raise Invalid("target")
            if s3 is None:
                import boto3
                s3 = boto3.client("s3")
            cmd, secrets_env = build_azure(take_input(s3, bucket, input_key), out_dir)
            child_env = {**{k: v for k, v in env.items() if k in ("PATH", "HOME", "LANG")}, **secrets_env}
        else:
            cmd = build_command(env, out_dir)
            child_env = {k: v for k, v in env.items() if k.startswith("AWS_") or k in ("PATH", "HOME", "LANG")}
    except Exception:  # noqa: BLE001 - never print what was inside the request
        print("invalid scan request", file=sys.stderr)
        return 2
    os.makedirs(out_dir, exist_ok=True)
    # Prowler exits non-zero when it finds problems, so success is judged by the output file.
    run(cmd, env=child_env, check=False, capture_output=True)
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
