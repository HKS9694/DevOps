"""Hand-built Prowler-shaped output. NOT captured from a real run: field names follow Prowler's
documentation of the OCSF and the older JSON formats, so check against a real scan before trusting
the parser in production."""
import json


def ocsf(check, status, severity, uid, region="ap-south-1"):
    return {"status_code": status, "severity": severity, "metadata": {"event_code": check, "product": {"name": "Prowler"}},
            "resources": [{"uid": uid, "name": uid.rsplit(":", 1)[-1], "region": region, "data": {"details": "secret-looking-detail"}}],
            "cloud": {"account": {"uid": "123456789012"}, "region": region}, "status_detail": "contains customer data: hunter2"}


def legacy(check, status, severity, resource, region="us-east-1"):
    return {"CheckID": check, "Status": status, "Severity": severity, "ResourceId": resource, "Region": region}


OCSF = json.dumps([
    ocsf("s3_bucket_level_public_access_block", "FAIL", "High", "arn:aws:s3:::acme-public"),
    ocsf("s3_bucket_level_public_access_block", "PASS", "High", "arn:aws:s3:::acme-private"),
    ocsf("iam_root_mfa_enabled", "FAIL", "Critical", "<root_account>", "us-east-1"),
    ocsf("vpc_flow_logs_enabled", "FAIL", "Informational", "vpc-1"),            # informational: dropped
    ocsf("some_manual_check", "MANUAL", "Medium", "x"),                           # not pass/fail: dropped
    {"unexpected": "shape"}, "not a dict",
])
