import importlib.util
import json
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("scanner_entrypoint", Path(__file__).resolve().parents[2] / "infra/docker/scanner/entrypoint.py")
ep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ep)

GOOD = {"SCAN_ROLE_ARN": "arn:aws:iam::123456789012:role/it-helpdesk-ro", "SCAN_EXTERNAL_ID": "ext-id-very-long-0123456789",
        "SCAN_REGIONS": "ap-south-1,us-east-1", "SCAN_CHECKS": "s3_bucket_level_public_access_block,iam_root_mfa_enabled",
        "SCAN_BUCKET": "results-bucket", "SCAN_KEY": "scans/" + "a" * 32 + ".json",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x", "DATABASE_URL": "must-not-reach-prowler", "PATH": "/usr/bin"}


def test_builds_a_prowler_command_that_assumes_the_customer_role():
    cmd = ep.build_command(GOOD, "/tmp/out")
    assert cmd[:3] == ["prowler", "aws", "--no-banner"] and "--role" in cmd and GOOD["SCAN_ROLE_ARN"] in cmd
    assert cmd[cmd.index("--region") + 1:cmd.index("--checks")] == ["ap-south-1", "us-east-1"]


@pytest.mark.parametrize("key,bad", [
    ("SCAN_ROLE_ARN", "arn:aws:iam::123456789012:user/x"), ("SCAN_ROLE_ARN", "x; rm -rf /"), ("SCAN_EXTERNAL_ID", "short"),
    ("SCAN_EXTERNAL_ID", "has space in it 0123456789"), ("SCAN_REGIONS", "us-east-1;ls"), ("SCAN_REGIONS", ""),
    ("SCAN_CHECKS", "--output-directory"), ("SCAN_CHECKS", "a b"), ("SCAN_CHECKS", ""),
])
def test_unsafe_input_never_reaches_a_command_line(key, bad):
    with pytest.raises(ep.Invalid):
        ep.build_command({**GOOD, key: bad}, "/tmp/out")


def test_runs_prowler_with_a_scrubbed_environment_and_uploads_the_one_result(tmp_path):
    seen = {}

    def fake_run(cmd, env, check, capture_output):
        seen["env"] = env
        (tmp_path / "out" / "x").mkdir(parents=True)
        (tmp_path / "out" / "x" / "out.ocsf.json").write_text(json.dumps([{"a": 1}]))
        return type("R", (), {"returncode": 3})()                  # Prowler exits non-zero when it finds problems

    class S3:
        def put_object(self, **kw):
            seen["put"] = kw

    assert ep.main(GOOD, run=fake_run, s3=S3(), out_dir=str(tmp_path / "out")) == 0
    assert "DATABASE_URL" not in seen["env"] and "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" in seen["env"]
    assert seen["put"]["Bucket"] == "results-bucket" and seen["put"]["Key"] == GOOD["SCAN_KEY"] and b"a" in seen["put"]["Body"]


def test_no_output_is_a_failure_and_bad_targets_are_refused_before_running(tmp_path):
    assert ep.main(GOOD, run=lambda *a, **k: None, s3=object(), out_dir=str(tmp_path / "none")) == 1
    called = []
    for bad in ({**GOOD, "SCAN_BUCKET": "../x"}, {**GOOD, "SCAN_KEY": "scans/../../etc"}, {**GOOD, "SCAN_ROLE_ARN": "nope"}):
        assert ep.main(bad, run=lambda *a, **k: called.append(1), s3=object(), out_dir=str(tmp_path / "o")) == 2
    assert called == []
