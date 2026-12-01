# One complete environment. envs/staging and envs/prod call this with different settings.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

locals {
  name = "${var.name_prefix}-${var.environment}"
  tags = { Project = var.name_prefix, Environment = var.environment, ManagedBy = "terraform" }
}

module "security" {
  source               = "../modules/security"
  name                 = local.name
  region               = var.region
  secret_recovery_days = var.secret_recovery_days
  tags                 = local.tags
}

module "network" {
  source             = "../modules/network"
  name               = local.name
  region             = var.region
  cidr               = var.vpc_cidr
  az_count           = var.az_count
  single_nat_gateway = var.single_nat_gateway
  kms_key_arn        = module.security.kms_key_arn
  tags               = local.tags
}

module "data" {
  source                      = "../modules/data"
  name                        = local.name
  vpc_id                      = module.network.vpc_id
  private_subnet_ids          = module.network.private_subnet_ids
  workloads_security_group_id = module.network.workloads_security_group_id
  kms_key_arn                 = module.security.kms_key_arn
  db_instance_class           = var.db_instance_class
  db_multi_az                 = var.db_multi_az
  db_backup_retention_days    = var.db_backup_retention_days
  deletion_protection         = var.deletion_protection
  redis_nodes                 = var.redis_nodes
  secret_recovery_days        = var.secret_recovery_days
  tags                        = local.tags
}

module "registry" {
  source      = "../modules/registry"
  name        = local.name
  kms_key_arn = module.security.kms_key_arn
  tags        = local.tags
}

module "edge" {
  source                      = "../modules/edge"
  name                        = local.name
  vpc_id                      = module.network.vpc_id
  public_subnet_ids           = module.network.public_subnet_ids
  workloads_security_group_id = module.network.workloads_security_group_id
  certificate_arn             = var.certificate_arn
  app_host                    = var.app_host
  bots_host                   = var.bots_host
  kms_key_arn                 = module.security.kms_key_arn
  deletion_protection         = var.deletion_protection
  tags                        = local.tags
}

module "ecs" {
  source                      = "../modules/ecs"
  name                        = local.name
  region                      = var.region
  vpc_id                      = module.network.vpc_id
  private_subnet_ids          = module.network.private_subnet_ids
  workloads_security_group_id = module.network.workloads_security_group_id
  kms_key_arn                 = module.security.kms_key_arn
  repository_urls             = module.registry.repository_urls
  services_enabled            = var.services_enabled
  sizing                      = var.sizing
  target_group_arns           = module.edge.target_group_arns
  secret_arns                 = module.security.secret_arns
  db = {
    host       = module.data.db_host
    port       = module.data.db_port
    name       = module.data.db_name
    username   = module.data.db_username
    secret_arn = module.data.db_secret_arn
  }
  redis_url_secret_arn    = module.data.redis_url_secret_arn
  evidence_bucket         = module.data.evidence_bucket
  evidence_bucket_arn     = module.data.evidence_bucket_arn
  scan_results_bucket     = module.data.scan_results_bucket
  scan_results_bucket_arn = module.data.scan_results_bucket_arn
  app_url                 = "https://${var.app_host}"
  oidc                    = var.oidc
  app_env                 = var.app_env
  tags                    = local.tags
}

module "observability" {
  source                     = "../modules/observability"
  name                       = local.name
  region                     = var.region
  kms_key_id                 = module.security.kms_key_id
  alert_emails               = var.alert_emails
  monthly_budget_usd         = var.monthly_budget_usd
  alb_arn_suffix             = module.edge.alb_arn_suffix
  target_group_arn_suffixes  = module.edge.target_group_arn_suffixes
  waf_acl_name               = module.edge.waf_acl_name
  cluster_name               = module.ecs.cluster_name
  service_names              = module.ecs.service_names
  api_log_group              = module.ecs.log_group_names["api"]
  db_identifier              = module.data.db_identifier
  redis_replication_group_id = module.data.redis_replication_group_id
  tags                       = local.tags
}

module "scheduler" {
  source              = "../modules/scheduler"
  name                = local.name
  enabled             = var.services_enabled
  cluster_arn         = module.ecs.cluster_arn
  task_definition_arn = module.ecs.jobs_task_definition_arn
  pass_role_arns      = module.ecs.pass_role_arns
  subnet_ids          = module.network.private_subnet_ids
  security_group_id   = module.network.workloads_security_group_id
  tags                = local.tags
}

module "cicd" {
  count                = var.github_repository == "" ? 0 : 1
  source               = "../modules/cicd"
  name                 = local.name
  region               = var.region
  github_repository    = var.github_repository
  github_environment   = var.github_environment
  create_oidc_provider = var.create_github_oidc_provider
  pull_environments    = var.image_pull_environments
  repository_arns      = module.registry.repository_arns
  cluster_name         = module.ecs.cluster_name
  pass_role_arns       = module.ecs.pass_role_arns
  db_identifier        = module.data.db_identifier
  tags                 = local.tags
}
