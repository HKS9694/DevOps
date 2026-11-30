# How GitHub Actions deploys: OpenID Connect, no stored AWS keys. Each role can be assumed only by a
# workflow of one repository running in one GitHub *environment* (so "production" needs its approval),
# and can only do what a deploy does: push images, register task definitions, run the migration task,
# update the services, and snapshot the database. It cannot change infrastructure (that is a person running Terraform).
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

variable "region" {
  type = string
}

variable "github_repository" {
  type        = string
  description = "owner/repository allowed to deploy."
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "Use owner/repository."
  }
}

variable "github_environment" {
  type        = string
  description = "GitHub environment whose workflows may assume the deploy role (staging or production)."
}

variable "create_oidc_provider" {
  type        = bool
  default     = true
  description = "One GitHub provider per AWS account: set false if it already exists."
}

variable "pull_environments" {
  type        = list(string)
  default     = []
  description = "Other GitHub environments that may PULL images from this account's registry (production promotes what passed staging)."
}

variable "repository_arns" {
  type = list(string)
}

variable "cluster_name" {
  type = string
}

variable "pass_role_arns" {
  type = list(string)
}

variable "db_identifier" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_caller_identity" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
  # GitHub's published root CA thumbprints (AWS no longer validates them for this provider, but the API requires a value).
  thumbprints  = ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"]
  provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com"
}

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = local.thumbprints
  tags            = var.tags
}

data "aws_iam_policy_document" "trust_deploy" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name                 = "${var.name}-deploy"
  assume_role_policy   = data.aws_iam_policy_document.trust_deploy.json
  max_session_duration = 7200
  tags                 = var.tags
}

data "aws_iam_policy_document" "deploy" {
  statement {
    sid       = "RegistryLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid = "PushAndPullImages"
    actions = ["ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload",
    "ecr:PutImage", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"]
    resources = var.repository_arns
  }
  statement {
    sid       = "TaskDefinitions"
    actions   = ["ecs:RegisterTaskDefinition", "ecs:DescribeTaskDefinition"]
    resources = ["*"] # these two actions do not support resource-level permissions
  }
  statement {
    sid       = "UpdateServices"
    actions   = ["ecs:UpdateService", "ecs:DescribeServices"]
    resources = ["arn:aws:ecs:${var.region}:${local.account}:service/${var.cluster_name}/*"]
  }
  statement {
    sid       = "RunMigration"
    actions   = ["ecs:RunTask"]
    resources = ["arn:aws:ecs:${var.region}:${local.account}:task-definition/${var.name}-jobs:*"]
    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = ["arn:aws:ecs:${var.region}:${local.account}:cluster/${var.cluster_name}"]
    }
  }
  statement {
    sid       = "WatchTasks"
    actions   = ["ecs:DescribeTasks", "ecs:StopTask"]
    resources = ["arn:aws:ecs:${var.region}:${local.account}:task/${var.cluster_name}/*"]
  }
  statement {
    sid       = "HandRolesToTasks"
    actions   = ["iam:PassRole"]
    resources = var.pass_role_arns
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }
  statement {
    sid       = "SnapshotBeforeDeploy"
    actions   = ["rds:CreateDBSnapshot", "rds:DescribeDBSnapshots"]
    resources = ["arn:aws:rds:${var.region}:${local.account}:db:${var.db_identifier}", "arn:aws:rds:${var.region}:${local.account}:snapshot:${var.db_identifier}-predeploy-*"]
  }
}

resource "aws_iam_role_policy" "deploy" {
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}

# Read-only access to this registry for production's promotion step.
data "aws_iam_policy_document" "trust_pull" {
  count = length(var.pull_environments) > 0 ? 1 : 0
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [for e in var.pull_environments : "repo:${var.github_repository}:environment:${e}"]
    }
  }
}

resource "aws_iam_role" "pull" {
  count              = length(var.pull_environments) > 0 ? 1 : 0
  name               = "${var.name}-image-pull"
  assume_role_policy = data.aws_iam_policy_document.trust_pull[0].json
  tags               = var.tags
}

data "aws_iam_policy_document" "pull" {
  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability", "ecr:DescribeImages"]
    resources = var.repository_arns
  }
}

resource "aws_iam_role_policy" "pull" {
  count  = length(var.pull_environments) > 0 ? 1 : 0
  role   = aws_iam_role.pull[0].id
  policy = data.aws_iam_policy_document.pull.json
}

output "deploy_role_arn" {
  value = aws_iam_role.deploy.arn
}

output "pull_role_arn" {
  value = length(aws_iam_role.pull) > 0 ? aws_iam_role.pull[0].arn : null
}
