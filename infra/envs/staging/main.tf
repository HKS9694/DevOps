# staging. Run from this directory:  terraform init -backend-config=backend.hcl && terraform plan
# Nothing here is applied by CI: a person runs plan and apply.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.74"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
  # Remote state: an encrypted S3 bucket with a lock table, created by you beforehand (see backend.hcl.example).
  backend "s3" {}
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "it-helpdesk", Environment = "staging", ManagedBy = "terraform" }
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "app_host" {
  type = string
}

variable "bots_host" {
  type = string
}

variable "certificate_arn" {
  type = string
}

variable "oidc" {
  type = object({ issuer = string, audience = string, jwks_url = string, client_id = string })
}

variable "services_enabled" {
  type    = bool
  default = false
}

variable "github_repository" {
  type    = string
  default = ""
}

variable "create_github_oidc_provider" {
  type    = bool
  default = true
}

variable "alert_emails" {
  type    = list(string)
  default = []
}

variable "monthly_budget_usd" {
  type    = number
  default = 0
}

variable "app_env" {
  type    = map(string)
  default = {}
}

module "stack" {
  source      = "../../stack"
  environment = "staging"
  region      = var.region

  app_host        = var.app_host
  bots_host       = var.bots_host
  certificate_arn = var.certificate_arn
  oidc            = var.oidc

  single_nat_gateway          = true
  db_instance_class           = "db.t4g.medium"
  db_multi_az                 = false
  db_backup_retention_days    = 7
  redis_nodes                 = 1
  deletion_protection         = false
  secret_recovery_days        = 7
  services_enabled            = var.services_enabled
  app_env                     = var.app_env
  alert_emails                = var.alert_emails
  github_repository           = var.github_repository
  github_environment          = "staging"
  image_pull_environments     = ["production"]
  create_github_oidc_provider = var.create_github_oidc_provider
  monthly_budget_usd          = var.monthly_budget_usd
}

output "deploy_role_arn" {
  value = module.stack.deploy_role_arn
}

output "image_pull_role_arn" {
  value = module.stack.image_pull_role_arn
}

output "alb_dns_name" {
  value = module.stack.alb_dns_name
}

output "nat_public_ips" {
  value = module.stack.nat_public_ips
}

output "repository_urls" {
  value = module.stack.repository_urls
}

output "cluster_name" {
  value = module.stack.cluster_name
}

output "secret_arns" {
  value = module.stack.secret_arns
}

output "db_secret_arn" {
  value = module.stack.db_secret_arn
}
