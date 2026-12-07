# The Fargate cluster and its services: api, worker, web, slack, teams, clamav (virus scanner).
# - private subnets, no public IPs; the API is reached only through private service discovery
# - one execution role (pull images, read this environment's secrets) and one task role per service
# - read-only root filesystems, non-root users (set in the images), rollback on failed deployments
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  namespace  = "${var.name}.internal"
  api_url    = "http://api.${local.namespace}:8000"

  secret_refs = {
    for k, v in var.secret_arns : k => v
  }

  db_secrets = { DB_PASSWORD = "${var.db.secret_arn}:password::" }

  # non-secret settings the backend reads (api, worker and the scheduled jobs)
  backend_env = merge({
    DB_HOST                  = var.db.host
    DB_PORT                  = tostring(var.db.port)
    DB_NAME                  = var.db.name
    DB_USER                  = var.db.username
    DB_SSLMODE               = "require"
    PUBLIC_WEB_URL           = var.app_url
    OIDC_ISSUER              = var.oidc.issuer
    OIDC_AUDIENCE            = var.oidc.audience
    OIDC_JWKS_URL            = var.oidc.jwks_url
    COMPLIANCE_S3_BUCKET     = var.evidence_bucket
    COMPLIANCE_KMS_KEY_ID    = var.kms_key_arn
    CLAMD_HOST               = "clamav.${local.namespace}"
    WATCHDOG_AWS_ACCOUNT_ID  = local.account_id
    FREE_SCAN_TRUST_XFF      = "1" # the API is only reachable from the dashboard, which passes the client address
    LOG_LEVEL                = "INFO"
    WATCHDOG_DEFAULT_REGIONS = "ap-south-1,us-east-1"
  }, local.scanner_env, var.app_env)

  # Where the worker starts isolated scan tasks (one container per scan, no database access).
  scanner_env = {
    WATCHDOG_ECS_CLUSTER            = "${var.name}-cluster"
    WATCHDOG_SCANNER_TASK           = "${var.name}-scanner"
    WATCHDOG_SCANNER_SUBNETS        = join(",", var.private_subnet_ids)
    WATCHDOG_SCANNER_SECURITY_GROUP = var.workloads_security_group_id
    WATCHDOG_RESULTS_BUCKET         = var.scan_results_bucket
  }

  backend_secrets = merge(
    { for k in ["ENCRYPTION_KEY", "ADMIN_TOKEN", "BOT_SERVICE_TOKEN", "ANTHROPIC_API_KEY", "HIBP_API_KEY", "SMTP_PASSWORD", "FREE_SCAN_PEPPER"] : k => local.secret_refs[k] },
    { REDIS_URL = var.redis_url_secret_arn },
    local.db_secrets,
  )

  services = {
    api = {
      image    = "${var.repository_urls["api"]}:${var.image_tag}"
      command  = null
      port     = 8000
      env      = local.backend_env
      secrets  = local.backend_secrets
      writable = ["/tmp"]
      health   = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)\""]
      lb       = null
      scale    = true
    }
    worker = {
      image    = "${var.repository_urls["api"]}:${var.image_tag}"
      command  = ["python", "-m", "app.worker"]
      port     = null
      env      = local.backend_env
      secrets  = local.backend_secrets
      writable = ["/tmp"]
      health   = null
      lb       = null
      scale    = false
    }
    web = {
      image    = "${var.repository_urls["web"]}:${var.image_tag}"
      command  = null
      port     = 3000
      env      = { APP_URL = var.app_url, BACKEND_URL = local.api_url, OIDC_ISSUER = var.oidc.issuer, OIDC_CLIENT_ID = var.oidc.client_id, SITE_CONTACT_EMAIL = lookup(var.app_env, "SITE_CONTACT_EMAIL", ""), OWNER_CONSOLE_PATH = lookup(var.app_env, "OWNER_CONSOLE_PATH", "") }
      secrets  = { AUTH_SECRET = local.secret_refs["AUTH_SECRET"], OIDC_CLIENT_SECRET = local.secret_refs["OIDC_CLIENT_SECRET"] }
      writable = ["/tmp", "/app/.next/cache"]
      health   = ["CMD-SHELL", "wget -qO- http://127.0.0.1:3000/login >/dev/null || exit 1"]
      lb       = { target_group_arn = var.target_group_arns["web"], port = 3000 }
      scale    = true
    }
    slack = {
      image    = "${var.repository_urls["slack-bot"]}:${var.image_tag}"
      command  = null
      port     = 3000
      env      = { BACKEND_URL = local.api_url, HEALTH_PORT = "3001", LOG_LEVEL = "INFO" }
      secrets  = { BOT_SERVICE_TOKEN = local.secret_refs["BOT_SERVICE_TOKEN"], SLACK_SIGNING_SECRET = local.secret_refs["SLACK_SIGNING_SECRET"], ENCRYPTION_KEY = local.secret_refs["ENCRYPTION_KEY"] }
      writable = ["/tmp"]
      health   = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:3001/healthz', timeout=3)\""]
      lb       = { target_group_arn = var.target_group_arns["slack"], port = 3000 }
      scale    = false
    }
    teams = {
      image    = "${var.repository_urls["teams-bot"]}:${var.image_tag}"
      command  = null
      port     = 3978
      env      = { BACKEND_URL = local.api_url, LOG_LEVEL = "INFO" }
      secrets  = { BOT_SERVICE_TOKEN = local.secret_refs["BOT_SERVICE_TOKEN"], ENCRYPTION_KEY = local.secret_refs["ENCRYPTION_KEY"] }
      writable = ["/tmp"]
      health   = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:3978/healthz', timeout=3)\""]
      lb       = { target_group_arn = var.target_group_arns["teams"], port = 3978 }
      scale    = false
    }
    clamav = {
      image    = var.clamav_image
      command  = null
      port     = 3310
      env      = {}
      secrets  = {}
      writable = ["/tmp", "/var/lib/clamav", "/run/clamav", "/var/log/clamav"]
      health   = ["CMD-SHELL", "/usr/local/bin/clamdcheck.sh"]
      lb       = null
      scale    = false
    }
  }

  # Services other tasks reach by name through private DNS.
  discoverable = toset(["api", "clamav"])
  # The image's own non-root user is used for all but ClamAV, which needs to write its signature database.
  root_images = toset(["clamav"])
}

resource "aws_ecs_cluster" "this" {
  name = "${var.name}-cluster"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
  tags = var.tags
}

resource "aws_service_discovery_private_dns_namespace" "this" {
  name        = local.namespace
  description = "Private names for ${var.name} services"
  vpc         = var.vpc_id
  tags        = var.tags
}

resource "aws_service_discovery_service" "this" {
  for_each = local.discoverable
  name     = each.value
  dns_config {
    namespace_id   = aws_service_discovery_private_dns_namespace.this.id
    routing_policy = "MULTIVALUE"
    dns_records {
      ttl  = 10
      type = "A"
    }
  }
  health_check_custom_config {
    failure_threshold = 1
  }
  tags = var.tags
}

# Only the API and the virus scanner are called by other tasks.
resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each                     = { api = 8000, clamav = 3310 }
  security_group_id            = var.workloads_security_group_id
  referenced_security_group_id = var.workloads_security_group_id
  from_port                    = each.value
  to_port                      = each.value
  ip_protocol                  = "tcp"
  description                  = "Between application tasks: ${each.key}"
}

# ------------------------------------------------------------------ logging
resource "aws_cloudwatch_log_group" "service" {
  for_each          = merge(local.services, { jobs = {}, scanner = {} })
  name              = "/${var.name}/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

# ------------------------------------------------------------------ IAM
data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-exec-"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_extra" {
  statement {
    sid     = "ReadThisEnvironmentsSecrets"
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat(
      values(var.secret_arns),
      [var.redis_url_secret_arn, var.db.secret_arn],
    )
  }
  statement {
    sid       = "DecryptSecretsAndLogs"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "execution_extra" {
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_extra.json
}

# Task roles: each service gets only what it needs. web, slack and teams need no AWS access at all.
data "aws_iam_policy_document" "api_task" {
  statement {
    sid       = "EvidenceFiles"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"]
    resources = ["${var.evidence_bucket_arn}/evidence/*"]
  }
  statement {
    sid       = "EvidenceKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.kms_key_arn]
  }
}

data "aws_iam_policy_document" "worker_task" {
  statement {
    sid       = "AssumeCustomerReadOnlyRoles"
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::*:role/${var.watchdog_role_name_prefix}*"]
  }
  # The monthly price refresh for the cost estimate reads AWS's public price list (free). It touches no customer account.
  statement {
    sid       = "ReadPublicPriceList"
    actions   = ["pricing:GetProducts"]
    resources = ["*"]
  }
  statement {
    sid       = "ScanHandoff"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${var.scan_results_bucket_arn}/*"]
  }
  # The worker removes its hand-off objects itself once a scan is over: the result, and (for Azure) the object that
  # briefly held the customer app's client secret, by exact version.
  statement {
    sid       = "ScanHandoffCleanup"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${var.scan_results_bucket_arn}/scans/*", "${var.scan_results_bucket_arn}/inputs/*"]
  }
  statement {
    sid       = "ScanHandoffKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.kms_key_arn]
  }
}

data "aws_iam_policy_document" "scanner_task" {
  statement {
    sid       = "AssumeCustomerReadOnlyRoles"
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::*:role/${var.watchdog_role_name_prefix}*"]
  }
  statement {
    sid       = "WriteOwnResultOnly"
    actions   = ["s3:PutObject"]
    resources = ["${var.scan_results_bucket_arn}/*"]
  }
  # Azure scans: the task reads its own input object (it holds the customer app's client secret) and deletes that exact
  # version before it runs anything. Only the inputs/ prefix: it can never read results or anything else in the bucket.
  statement {
    sid       = "ReadAndRemoveOwnInputOnly"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${var.scan_results_bucket_arn}/inputs/*"]
  }
  statement {
    sid       = "ResultKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role" "task" {
  for_each           = toset(["api", "worker", "web", "slack", "teams", "clamav", "scanner"])
  name_prefix        = "${var.name}-${each.value}-"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "api" {
  role   = aws_iam_role.task["api"].id
  policy = data.aws_iam_policy_document.api_task.json
}

resource "aws_iam_role_policy" "scanner" {
  role   = aws_iam_role.task["scanner"].id
  policy = data.aws_iam_policy_document.scanner_task.json
}

# The worker (and the scheduled jobs, which use its role) may start the scanner task and nothing else.
data "aws_iam_policy_document" "worker_runs_scanner" {
  statement {
    sid       = "StartScanner"
    actions   = ["ecs:RunTask"]
    resources = ["arn:aws:ecs:${var.region}:${local.account_id}:task-definition/${var.name}-scanner:*"]
    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [aws_ecs_cluster.this.arn]
    }
  }
  statement {
    sid       = "WatchOwnScans"
    actions   = ["ecs:DescribeTasks", "ecs:StopTask"]
    resources = ["arn:aws:ecs:${var.region}:${local.account_id}:task/${aws_ecs_cluster.this.name}/*"]
  }
  statement {
    sid       = "HandRolesToTheTask"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.execution.arn, aws_iam_role.task["scanner"].arn]
  }
}

resource "aws_iam_role_policy" "worker_runs_scanner" {
  role   = aws_iam_role.task["worker"].id
  policy = data.aws_iam_policy_document.worker_runs_scanner.json
}

resource "aws_iam_role_policy" "worker" {
  role   = aws_iam_role.task["worker"].id
  policy = data.aws_iam_policy_document.worker_task.json
}

# ------------------------------------------------------------------ task definitions and services
resource "aws_ecs_task_definition" "this" {
  for_each                 = local.services
  family                   = "${var.name}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.sizing[each.key].cpu
  memory                   = var.sizing[each.key].memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task[each.key].arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  dynamic "volume" {
    for_each = toset(each.value.writable)
    content {
      name = "w${index(each.value.writable, volume.value)}"
    }
  }
  container_definitions = jsonencode([merge({
    name                   = each.key
    image                  = each.value.image
    essential              = true
    readonlyRootFilesystem = !contains(local.root_images, each.key)
    environment            = [for k, v in each.value.env : { name = k, value = v }]
    secrets                = [for k, v in each.value.secrets : { name = k, valueFrom = v }]
    mountPoints            = [for p in each.value.writable : { sourceVolume = "w${index(each.value.writable, p)}", containerPath = p }]
    portMappings           = each.value.port == null ? [] : [{ containerPort = each.value.port, protocol = "tcp" }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.service[each.key].name
        awslogs-region        = var.region
        awslogs-stream-prefix = each.key
      }
    }
    },
    each.value.command == null ? {} : { command = each.value.command },
    each.value.health == null ? {} : { healthCheck = { command = each.value.health, interval = 30, timeout = 5, retries = 3, startPeriod = 60 } },
  )])
  tags = var.tags
}

resource "aws_ecs_service" "this" {
  for_each        = local.services
  name            = each.key
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.this[each.key].arn
  desired_count   = var.services_enabled ? var.sizing[each.key].min : 0
  launch_type     = "FARGATE"

  platform_version                   = "LATEST"
  health_check_grace_period_seconds  = each.value.lb == null ? null : 90
  deployment_minimum_healthy_percent = each.key == "worker" || each.key == "clamav" ? 0 : 100
  deployment_maximum_percent         = 200
  enable_execute_command             = false
  propagate_tags                     = "SERVICE"

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [var.workloads_security_group_id]
    assign_public_ip = false
  }

  dynamic "load_balancer" {
    for_each = each.value.lb == null ? [] : [each.value.lb]
    content {
      target_group_arn = load_balancer.value.target_group_arn
      container_name   = each.key
      container_port   = load_balancer.value.port
    }
  }

  dynamic "service_registries" {
    for_each = contains(local.discoverable, each.key) ? [1] : []
    content {
      registry_arn = aws_service_discovery_service.this[each.key].arn
    }
  }

  # The deploy pipeline registers new task definition revisions; Terraform must not roll them back.
  lifecycle {
    ignore_changes = [task_definition, desired_count]
  }
  tags = var.tags
}

# ------------------------------------------------------------------ autoscaling (api and web)
resource "aws_appautoscaling_target" "this" {
  for_each           = { for k, v in local.services : k => v if v.scale }
  service_namespace  = "ecs"
  scalable_dimension = "ecs:service:DesiredCount"
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.this[each.key].name}"
  min_capacity       = var.services_enabled ? var.sizing[each.key].min : 0
  max_capacity       = var.services_enabled ? var.sizing[each.key].max : 0
}

resource "aws_appautoscaling_policy" "cpu" {
  for_each           = aws_appautoscaling_target.this
  name               = "${var.name}-${each.key}-cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = each.value.service_namespace
  scalable_dimension = each.value.scalable_dimension
  resource_id        = each.value.resource_id
  target_tracking_scaling_policy_configuration {
    target_value       = 60
    scale_in_cooldown  = 300
    scale_out_cooldown = 60
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

# ------------------------------------------------------------------ one-off tasks
# Scheduled jobs and migrations run the API image with a different command (set when started).
resource "aws_ecs_task_definition" "jobs" {
  family                   = "${var.name}-jobs"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task["worker"].arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  volume {
    name = "tmp"
  }
  container_definitions = jsonencode([{
    name                   = "jobs"
    image                  = "${var.repository_urls["api"]}:${var.image_tag}"
    essential              = true
    command                = ["python", "-m", "app.jobs", "purge"]
    readonlyRootFilesystem = true
    environment            = [for k, v in local.backend_env : { name = k, value = v }]
    secrets                = [for k, v in local.backend_secrets : { name = k, valueFrom = v }]
    mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp" }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.service["jobs"].name
        awslogs-region        = var.region
        awslogs-stream-prefix = "jobs"
      }
    }
  }])
  tags = var.tags
}

# One container per scan: Prowler only, no database, no application secrets. It assumes the customer's
# read-only role itself and writes one result file, which the worker reads and deletes.
resource "aws_ecs_task_definition" "scanner" {
  family                   = "${var.name}-scanner"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 4096
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task["scanner"].arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  volume {
    name = "tmp"
  }
  container_definitions = jsonencode([{
    name                   = "scanner"
    image                  = "${var.repository_urls["watchdog-scanner"]}:${var.image_tag}"
    essential              = true
    readonlyRootFilesystem = true
    environment            = []
    secrets                = []
    mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp" }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.service["scanner"].name
        awslogs-region        = var.region
        awslogs-stream-prefix = "scanner"
      }
    }
  }])
  tags = var.tags
}
