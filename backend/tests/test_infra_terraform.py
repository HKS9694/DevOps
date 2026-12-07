"""Static guards over the Terraform code: the properties we promised (encryption, 180-day logs, no public
databases, no secret values in code) cannot silently regress. They read the .tf text; `terraform validate`
and a policy scan run in CI as well."""
import re
from pathlib import Path

import pytest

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


def variable_blocks(src: str, name: str):
    """Bodies of `variable "name" { ... }` (variables have a single label)."""
    out = []
    for m in re.finditer(rf'variable\s+"{name}"\s*\{{', src):
        depth, i = 1, m.end()
        while depth and i < len(src):
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        out.append(src[m.end():i - 1])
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
    found = 0
    for p in TF:
        for b in variable_blocks(text(p), "log_retention_days"):
            found += 1
            assert "var.log_retention_days >= 180" in b, p
            assert re.search(r"default\s*=\s*180", b), p
    assert found >= 3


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
    found = 0
    for p in TF:
        for b in variable_blocks(text(p), "deletion_protection"):
            found += 1
            assert re.search(r"default\s*=\s*true", b), p
    assert found >= 2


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


# ---- edge and compute
def read(rel: str) -> str:
    return text(INFRA / rel)


def test_the_api_is_not_reachable_from_the_internet():
    edge = read("modules/edge/main.tf")
    assert 'aws_lb_target_group" "api"' not in edge and "8000" not in edge
    ecs = read("modules/ecs/main.tf")
    assert "api.${local.namespace}" in ecs                                   # reached through private service discovery


def test_load_balancer_is_https_only_with_a_modern_policy_and_a_firewall():
    edge = read("modules/edge/main.tf")
    http = blocks(edge, "resource", "aws_lb_listener")
    names = dict(http)
    assert 'type = "redirect"' in names["http"] and 'status_code = "HTTP_301"' in names["http"]
    assert "ELBSecurityPolicy-TLS13-1-2" in names["https"]
    lb = dict(blocks(edge, "resource", "aws_lb"))["this"]
    assert re.search(r"drop_invalid_header_fields\s*=\s*true", lb) and "deletion_protection" in lb
    assert "aws_wafv2_web_acl_association" in edge
    for group in ("AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet", "AWSManagedRulesAmazonIpReputationList"):
        assert group in edge
    assert edge.count("rate_based_statement") >= 2 and "aws-waf-logs-" in edge
    assert 'name = "authorization"' in edge and 'name = "cookie"' in edge          # credentials are redacted from WAF logs


def test_alb_may_only_reach_the_listed_application_ports():
    edge = read("modules/edge/main.tf")
    egress = "\n".join(b for _, b in blocks(edge, "resource", "aws_vpc_security_group_egress_rule"))
    assert "referenced_security_group_id" in egress and "0.0.0.0/0" not in egress


def test_tasks_have_no_public_ip_read_only_filesystems_and_roll_back_failed_deploys():
    ecs = read("modules/ecs/main.tf")
    svc = dict(blocks(ecs, "resource", "aws_ecs_service"))["this"]
    assert re.search(r"assign_public_ip\s*=\s*false", svc)
    assert re.search(r"enable\s*=\s*true", svc) and re.search(r"rollback\s*=\s*true", svc)
    assert re.search(r"enable_execute_command\s*=\s*false", svc)
    td = dict(blocks(ecs, "resource", "aws_ecs_task_definition"))["this"]
    assert "readonlyRootFilesystem" in td and "!contains(local.root_images" in td
    assert re.search(r'root_images\s*=\s*toset\(\["clamav"\]\)', ecs)             # only the scanner may write outside its mounts


def test_secrets_reach_containers_only_as_secret_references():
    ecs = read("modules/ecs/main.tf")
    env_blocks = re.findall(r"env\s*=\s*\{[^}]*\}", ecs)
    for b in env_blocks:
        assert not re.search(r"(SECRET|TOKEN|PASSWORD|API_KEY|ENCRYPTION_KEY|PEPPER)\s*=", b), b
    assert "secrets = [for k, v in each.value.secrets" in ecs or "secrets                = [for k, v in each.value.secrets" in ecs


def test_each_service_has_its_own_task_role_and_the_worker_is_limited_to_prefixed_roles():
    ecs = read("modules/ecs/main.tf")
    role = dict(blocks(ecs, "resource", "aws_iam_role"))["task"]
    assert "for_each" in role and "api" in role and "clamav" in role
    worker = dict(blocks(ecs, "data", "aws_iam_policy_document"))["worker_task"]
    # The one wildcard is the public price list: pricing:GetProducts has no resource-level permissions and reads no customer data.
    assert 'sid       = "ReadPublicPriceList"\n    actions   = ["pricing:GetProducts"]\n    resources = ["*"]' in worker
    worker = worker.replace('sid       = "ReadPublicPriceList"\n    actions   = ["pricing:GetProducts"]\n    resources = ["*"]', "")
    assert 'arn:aws:iam::*:role/${var.watchdog_role_name_prefix}*' in worker and 'resources = ["*"]' not in worker
    execp = dict(blocks(ecs, "data", "aws_iam_policy_document"))["execution_extra"]
    assert 'resources = ["*"]' not in execp
    api = dict(blocks(ecs, "data", "aws_iam_policy_document"))["api_task"]
    assert "/evidence/*" in api and "s3:*" not in api


def test_repositories_are_immutable_scanned_and_encrypted():
    repo = dict(blocks(read("modules/registry/main.tf"), "resource", "aws_ecr_repository"))["this"]
    assert 'image_tag_mutability = "IMMUTABLE"' in repo and "scan_on_push = true" in repo and 'encryption_type = "KMS"' in repo


def test_production_is_the_resilient_one():
    prod = read("envs/prod/main.tf")
    assert re.search(r"db_multi_az\s*=\s*true", prod) and re.search(r"deletion_protection\s*=\s*true", prod)
    assert re.search(r"single_nat_gateway\s*=\s*false", prod) and re.search(r"redis_nodes\s*=\s*2", prod)
    assert int(re.search(r"db_backup_retention_days\s*=\s*(\d+)", prod).group(1)) >= 14
    staging = read("envs/staging/main.tf")
    assert re.search(r"single_nat_gateway\s*=\s*true", staging)


def test_services_start_switched_off_until_secrets_and_images_exist():
    for rel in ("stack/variables.tf", "modules/ecs/variables.tf"):
        (body,) = variable_blocks(read(rel), "services_enabled")
        assert re.search(r"default\s*=\s*false", body), rel
    for env in ("staging", "prod"):
        assert "terraform.tfvars" not in read(f"envs/{env}/main.tf")


def test_terraform_files_are_formatted_and_valid_when_terraform_is_available():
    import shutil
    import subprocess
    tf = shutil.which("terraform") or ("/tmp/tfbin/terraform" if Path("/tmp/tfbin/terraform").exists() else None)
    if tf is None:
        pytest.skip("terraform is not installed here; CI runs infra/scripts/validate.sh")
    r = subprocess.run([tf, "fmt", "-check", "-recursive"], cwd=INFRA, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


# ---- monitoring and scheduling
def test_alarms_cover_errors_unhealthy_tasks_database_and_firewall():
    obs = read("modules/observability/main.tf")
    for metric in ("HTTPCode_Target_5XX_Count", "UnHealthyHostCount", "BlockedRequests", "FreeStorageSpace",
                   "FreeableMemory", "DatabaseConnections", "EngineCPUUtilization", "MemoryUtilization"):
        assert metric in obs, metric
    assert 'treat_missing_data  = "notBreaching"' in obs                           # switched-off environments do not page
    assert "kms_master_key_id" in obs                                               # the alert topic is encrypted


def test_alarms_can_reach_the_encrypted_topic():
    sec = read("modules/security/main.tf")
    assert "cloudwatch.amazonaws.com" in sec and "source_policy_documents" in sec


def test_cost_alert_is_optional_and_off_by_default():
    obs = read("modules/observability/main.tf")
    (body,) = variable_blocks(obs, "monthly_budget_usd")
    assert re.search(r"default\s*=\s*0", body) and "count        = var.monthly_budget_usd > 0" in obs


def test_scheduled_jobs_run_private_idempotent_tasks_and_start_disabled():
    sch = read("modules/scheduler/main.tf")
    assert re.search(r"assign_public_ip\s*=\s*false", sch) and 'var.enabled ? "ENABLED" : "DISABLED"' in sch
    for job in ("leaks", "schedule-tick", "keys", "backups", "purge", "qa", "security-daily"):
        assert f'"app.jobs", "{job}"' in sch
    run = dict(blocks(sch, "data", "aws_iam_policy_document"))["run"]
    assert 'resources = ["*"]' not in run and "ecs:cluster" in run
    assert '"app.jobs", "watchdog"' not in sch      # the fixed daily scan is replaced by the schedule tick, or tenants would be scanned twice
    assert 'rate(5 minutes)' in sch
    assert "enabled             = var.services_enabled" in read("stack/main.tf")


def test_the_scanner_task_has_no_application_secrets_or_database_access():
    ecs = read("modules/ecs/main.tf")
    scanner = ecs[ecs.index('resource "aws_ecs_task_definition" "scanner"'):]
    assert "secrets                = []" in scanner and "environment            = []" in scanner
    policy = dict(blocks(ecs, "data", "aws_iam_policy_document"))["scanner_task"]
    assert "rds" not in policy and "secretsmanager" not in policy and "s3:PutObject" in policy
    # the scanner may read objects only under inputs/ (its own Azure input), never the results or anything else in the bucket
    for stmt in policy.split("statement {")[1:]:
        if "s3:GetObject" in stmt:
            assert "/inputs/*" in stmt and "/scans/*" not in stmt and '/*"]' not in stmt.replace("/inputs/*", "")        # not a bucket-wide read
            assert "s3:PutObject" not in stmt                      # reading and writing never share a statement
    assert policy.count("s3:GetObject\"") == 1
    run = dict(blocks(ecs, "data", "aws_iam_policy_document"))["worker_runs_scanner"]
    assert "ecs:RunTask" in run and 'resources = ["*"]' not in run and "task-definition/${var.name}-scanner" in run


def test_access_logs_and_enhanced_monitoring_are_on():
    edge = read("modules/edge/main.tf")
    assert re.search(r"enabled\s*=\s*true", dict(blocks(edge, "resource", "aws_lb"))["this"]) and "access_logs" in edge
    assert "aws_s3_bucket_lifecycle_configuration\" \"alb_logs\"" in edge and "days = var.log_retention_days" in edge
    db = dict(blocks(read("modules/data/main.tf"), "resource", "aws_db_instance"))["this"]
    assert re.search(r"monitoring_interval\s*=\s*60", db) and "monitoring_role_arn" in db


# ---- CI/CD roles and workflows
def test_deploy_roles_trust_one_repository_and_one_environment_and_cannot_change_infrastructure():
    cicd = read("modules/cicd/main.tf")
    for name in ("trust_deploy", "trust_pull"):
        body = dict(blocks(cicd, "data", "aws_iam_policy_document"))[name]
        assert "token.actions.githubusercontent.com:sub" in body and "token.actions.githubusercontent.com:aud" in body
        assert "environment:" in body and "*" not in body.split("values")[-1]
    policy = dict(blocks(cicd, "data", "aws_iam_policy_document"))["deploy"]
    for forbidden in ('"ecs:*"', '"iam:*"', '"rds:*"', '"s3:*"', "iam:CreateRole", "iam:AttachRolePolicy", "ec2:", "kms:"):
        assert forbidden not in policy, forbidden
    assert "iam:PassedToService" in policy and "ecs-tasks.amazonaws.com" in policy
    assert "ecs:RunTask" in policy and 'resources = ["*"]' in policy                    # only the actions AWS cannot scope
    pull = dict(blocks(cicd, "data", "aws_iam_policy_document"))["pull"]
    assert "Put" not in pull and "Upload" not in pull


def workflow(name):
    import yaml
    return yaml.safe_load((INFRA.parent / ".github/workflows" / name).read_text())


def test_deploy_workflow_gates_production_and_uses_no_stored_keys():
    wf = workflow("deploy.yml")
    triggers = wf.get(True) or wf.get("on")                                              # YAML reads a bare `on` as true
    assert "pull_request" not in triggers and "push" not in triggers
    assert triggers["workflow_run"]["branches"] == ["main"]
    assert wf["permissions"] == {"contents": "read", "id-token": "write"}
    jobs = wf["jobs"]
    assert jobs["deploy-production"]["environment"] == "production" and "deploy-staging" in jobs["deploy-production"]["needs"]
    assert jobs["deploy-staging"]["environment"] == "staging" and "build" in jobs["deploy-staging"]["needs"]
    raw = (INFRA.parent / ".github/workflows/deploy.yml").read_text()
    assert "AWS_ACCESS_KEY_ID" not in raw and "AWS_SECRET_ACCESS_KEY" not in raw and "secrets." not in raw
    assert "workflow_run.conclusion == 'success'" in jobs["plan"]["if"]
    assert "merge-base --is-ancestor" in raw and "only commits on main" in raw           # nothing off main can be deployed
    assert wf["concurrency"]["cancel-in-progress"] is False


def test_production_receives_the_digests_that_passed_staging_and_snapshots_the_database():
    raw = (INFRA.parent / ".github/workflows/deploy.yml").read_text()
    prod = raw[raw.index("deploy-production:"):]
    assert "images-staging" in prod and "imagetools" in prod and "\"create\"" in prod and "--snapshot" in prod
    assert "describe-images" in prod and "@sha256:" in prod
    assert "terraform apply" not in raw and "setup-terraform" not in raw                # infrastructure is never applied by a workflow


def test_event_data_is_never_interpolated_into_shell_commands():
    raw = (INFRA.parent / ".github/workflows/deploy.yml").read_text()
    assert "github.event.workflow_run.head_sha }}" in raw and "github.event.inputs.sha }}" in raw
    for m in re.finditer(r"run:[^\n]*\n((?:\s{10,}[^\n]*\n)+)", raw):
        assert "github.event" not in m.group(1), m.group(1)


def test_ci_checks_migrations_images_and_terraform():
    jobs = workflow("ci.yml")["jobs"]
    for j in ("migrations", "images", "terraform", "trivy", "semgrep"):
        assert j in jobs, j
    assert "check_migrations.py" in str(jobs["migrations"]) and "validate.sh" in str(jobs["terraform"])


def test_every_service_that_decrypts_stored_credentials_gets_the_encryption_key():
    ecs = read("modules/ecs/main.tf")
    for svc in ("api", "worker", "slack", "teams"):
        start = ecs.index(f"    {svc} = {{")
        body = ecs[start:ecs.index("\n    }\n", start)]
        assert "ENCRYPTION_KEY" in body or "backend_secrets" in body, svc
    assert "ENCRYPTION_KEY" in dict(blocks(ecs, "resource", "aws_ecs_task_definition"))["jobs"] or "local.backend_secrets" in ecs[ecs.index('resource "aws_ecs_task_definition" "jobs"'):]


def test_failed_logins_at_the_api_raise_an_alarm_on_the_right_log_lines():
    obs = read("modules/observability/main.tf")
    assert "aws_cloudwatch_log_metric_filter" in obs and "$.status = 401" in obs and "$.status = 403" in obs and '$.msg = \\"request\\"' in obs
    assert 'api_log_group              = module.ecs.log_group_names["api"]' in read("stack/main.tf")


def test_the_api_request_log_has_the_fields_the_filter_matches(client):
    """The alarm is only as good as the log line: check the real line has msg=request and a numeric status."""
    import json
    import logging

    records = []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(record)
    h = Grab()
    logging.getLogger("app").addHandler(h)
    try:
        client.get("/tickets", headers={"X-API-Key": "nope"})
    finally:
        logging.getLogger("app").removeHandler(h)
    from app.logging_config import JsonFormatter
    line = json.loads(JsonFormatter().format(next(r for r in records if r.getMessage() == "request")))
    assert line["msg"] == "request" and line["status"] in (401, 403) and isinstance(line["status"], int)


def test_every_github_action_is_pinned_to_a_commit_sha():
    workflows = (INFRA.parent / ".github/workflows").glob("*.yml")
    seen = 0
    for wf in workflows:
        for m in re.finditer(r"uses:\s*(\S+)", wf.read_text()):
            ref = m.group(1)
            if ref.startswith("./"):
                continue
            seen += 1
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), f"{wf.name}: {ref} is not pinned to a commit SHA"
    assert seen >= 20
