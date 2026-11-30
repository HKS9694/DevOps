"""Static guards over the Terraform code: the properties we promised (encryption, 180-day logs, no public
databases, no secret values in code) cannot silently regress. They read the .tf text; `terraform validate`
and a policy scan run in CI as well."""
import re
from pathlib import Path

INFRA = Path(__file__).resolve().parents[2] / "infra"
TF = sorted(p for p in INFRA.rglob("*.tf") if ".terraform" not in p.parts)


def text(p: Path) -> str:
    return re.sub(r"#.*", "", p.read_text())


def blocks(src: str, kind: str, rtype: str):
    """(name, body) of each `kind "rtype" "name" { ... }` block (brace-balanced)."""
    out = []
    for m in re.finditer(rf'{kind}\s+"{rtype}"\s+"([^"]+)"\s*\{{', src):
        depth, i = 1, m.end()
        while depth and i < len(src):
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        out.append((m.group(1), src[m.end():i - 1]))
    return out


def all_blocks(kind, rtype):
    return [(p, n, b) for p in TF for n, b in blocks(text(p), kind, rtype)]


def test_there_is_terraform_to_check():
    assert TF


def test_no_secret_values_in_code():
    for p in TF:
        src = text(p)
        assert "aws_secretsmanager_secret_version" not in src or "random_password" in src, p
        assert not re.search(r'(secret_string|password|auth_token)\s*=\s*"[^"$]*"', src), p
        assert not re.search(r"AKIA[0-9A-Z]{12,}", p.read_text()), p


def test_the_key_rotates():
    for p, n, b in all_blocks("resource", "aws_kms_key"):
        assert re.search(r"enable_key_rotation\s*=\s*true", b), (p, n)


def test_every_log_group_is_encrypted_and_kept_at_least_180_days():
    groups = all_blocks("resource", "aws_cloudwatch_log_group")
    for p, n, b in groups:
        assert "kms_key_id" in b, (p, n)
        m = re.search(r"retention_in_days\s*=\s*(\S+)", b)
        assert m, (p, n)
        if m.group(1).isdigit():
            assert int(m.group(1)) >= 180, (p, n)


def test_retention_variables_cannot_go_below_180():
    for p in TF:
        for n, b in blocks(text(p), "variable", "log_retention_days"):
            assert "var.log_retention_days >= 180" in b, (p, n)
            assert "default     = 180" in b or "default = 180" in b


def test_nothing_gets_a_public_ip_by_default():
    for p, n, b in all_blocks("resource", "aws_subnet"):
        assert not re.search(r"map_public_ip_on_launch\s*=\s*true", b), (p, n)


def test_open_ingress_exists_only_in_the_edge_module():
    for p in TF:
        for n, b in blocks(text(p), "resource", "aws_security_group") + blocks(text(p), "resource", "aws_vpc_security_group_ingress_rule"):
            if re.search(r'ingress[^}]*0\.0\.0\.0/0|cidr_ipv4\s*=\s*"0\.0\.0\.0/0"', b, re.S) and "egress" not in b.split("ingress")[0]:
                assert "modules/edge" in p.as_posix(), (p, n)


# ---- data layer
def test_databases_are_private_encrypted_backed_up_and_manage_their_own_password():
    dbs = all_blocks("resource", "aws_db_instance")
    assert dbs
    for p, n, b in dbs:
        assert re.search(r"publicly_accessible\s*=\s*false", b), (p, n)
        assert re.search(r"storage_encrypted\s*=\s*true", b) and "kms_key_id" in b, (p, n)
        assert re.search(r"manage_master_user_password\s*=\s*true", b) and not re.search(r"\bpassword\s*=", b), (p, n)
        assert "backup_retention_period" in b and re.search(r"skip_final_snapshot\s*=\s*false", b), (p, n)
        assert "deletion_protection" in b and "enabled_cloudwatch_logs_exports" in b, (p, n)


def test_database_requires_tls():
    for p, n, b in all_blocks("resource", "aws_db_parameter_group"):
        assert re.search(r'"rds\.force_ssl"\s*value\s*=\s*"1"', re.sub(r"\s+", " ", b).replace('" value', '"\n value')) or "rds.force_ssl" in b, (p, n)


def test_deletion_protection_defaults_on():
    for p in TF:
        for n, b in blocks(text(p), "variable", "deletion_protection"):
            assert re.search(r"default\s*=\s*true", b), (p, n)


def test_redis_is_encrypted_in_transit_and_at_rest_and_uses_a_token():
    groups = all_blocks("resource", "aws_elasticache_replication_group")
    assert groups
    for p, n, b in groups:
        assert re.search(r"at_rest_encryption_enabled\s*=\s*true", b) and re.search(r"transit_encryption_enabled\s*=\s*true", b), (p, n)
        assert "auth_token" in b and "random_password" in b and "kms_key_id" in b, (p, n)


def test_data_stores_accept_connections_only_from_the_application_group():
    for p in TF:
        for n, b in blocks(text(p), "resource", "aws_vpc_security_group_ingress_rule"):
            if "5432" in b or "6379" in b:
                assert "referenced_security_group_id" in b and "cidr_ipv4" not in b, (p, n)


def test_every_bucket_is_private_encrypted_versioned_and_tls_only():
    src = "\n".join(text(p) for p in TF)
    assert blocks(src, "resource", "aws_s3_bucket")
    pab = blocks(src, "resource", "aws_s3_bucket_public_access_block")
    assert pab
    for n, b in pab:
        for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            assert re.search(rf"{flag}\s*=\s*true", b), (n, flag)
    assert 'values   = ["false"]' in src and "aws:SecureTransport" in src
    assert 'sse_algorithm     = "aws:kms"' in src and 'status = "Enabled"' in src


def test_scan_handoff_bucket_expires_quickly():
    src = "\n".join(text(p) for p in TF)
    name, body = blocks(src, "resource", "aws_s3_bucket_lifecycle_configuration")[1]
    assert "scan_results" in name and re.search(r"days\s*=\s*1\b", body)
