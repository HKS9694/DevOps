# Daily jobs as one-off Fargate tasks started by EventBridge Scheduler: breach scan, cloud scans,
# free-check purge and quality scoring. Disabled until the services are switched on.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

variable "name" {
  type = string
}

variable "enabled" {
  type = bool
}

variable "cluster_arn" {
  type = string
}

variable "task_definition_arn" {
  type = string
}

variable "pass_role_arns" {
  type = list(string)
}

variable "subnet_ids" {
  type = list(string)
}

variable "security_group_id" {
  type = string
}

variable "schedules" {
  type = map(object({ cron = string, command = list(string) }))
  default = {
    leaks = { cron = "cron(30 2 * * ? *)", command = ["python", "-m", "app.jobs", "leaks"] }
    # Cloud scans follow each company's own schedule (Cloud page). The tick finds due schedules and queues the scans;
    # it replaces the old fixed daily "watchdog" job, which would scan a second time.
    cloud-schedule = { cron = "rate(5 minutes)", command = ["python", "-m", "app.jobs", "schedule-tick"] }
    keys           = { cron = "cron(30 3 * * ? *)", command = ["python", "-m", "app.jobs", "keys"] }
    backups        = { cron = "cron(45 3 * * ? *)", command = ["python", "-m", "app.jobs", "backups"] }
    purge          = { cron = "cron(0 4 * * ? *)", command = ["python", "-m", "app.jobs", "purge"] }
    qa             = { cron = "cron(30 4 * * ? *)", command = ["python", "-m", "app.jobs", "qa"] }
    security       = { cron = "cron(30 5 * * ? *)", command = ["python", "-m", "app.jobs", "security-daily"] }
    # Monthly: refresh the public AWS price list used by the cost estimate (the estimate works from a bundled list until this has run once).
    prices = { cron = "cron(0 3 1 * ? *)", command = ["python", "-m", "app.jobs", "refresh-prices"] }
  }
  description = "Schedules in UTC (EventBridge cron or rate expressions). Each job is idempotent and safe to run twice."
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "run" {
  statement {
    actions   = ["ecs:RunTask"]
    resources = [var.task_definition_arn, replace(var.task_definition_arn, "/:\\d+$/", ":*")]
    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [var.cluster_arn]
    }
  }
  statement {
    actions   = ["iam:PassRole"]
    resources = var.pass_role_arns
  }
}

resource "aws_iam_role" "scheduler" {
  name_prefix        = "${var.name}-scheduler-"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "run" {
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.run.json
}

resource "aws_scheduler_schedule" "job" {
  for_each                     = var.schedules
  name                         = "${var.name}-${each.key}"
  description                  = "Scheduled job: ${each.key}"
  schedule_expression          = each.value.cron
  schedule_expression_timezone = "UTC"
  state                        = var.enabled ? "ENABLED" : "DISABLED"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = var.cluster_arn
    role_arn = aws_iam_role.scheduler.arn
    ecs_parameters {
      task_definition_arn = var.task_definition_arn
      launch_type         = "FARGATE"
      platform_version    = "LATEST"
      network_configuration {
        subnets          = var.subnet_ids
        security_groups  = [var.security_group_id]
        assign_public_ip = false
      }
    }
    input = jsonencode({ containerOverrides = [{ name = "jobs", command = each.value.command }] })
    retry_policy {
      maximum_retry_attempts       = 1
      maximum_event_age_in_seconds = 3600
    }
  }
}
