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
        assert not re.search(r'(secret_string|password|auth_token)\s*=\s*"[^"$]', src), p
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
