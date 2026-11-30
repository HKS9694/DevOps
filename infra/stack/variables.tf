variable "environment" {
  type        = string
  description = "staging or prod. Used in names and tags."
  validation {
    condition     = contains(["staging", "prod"], var.environment)
    error_message = "Use staging or prod."
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "name_prefix" {
  type    = string
  default = "it-helpdesk"
}

variable "app_host" {
  type        = string
  description = "Dashboard host name, for example app.example.com."
}

variable "bots_host" {
  type        = string
  description = "Host name Slack and Teams call, for example bots.example.com."
}

variable "certificate_arn" {
  type        = string
  description = "ACM certificate in this region covering app_host and bots_host."
}

variable "oidc" {
  type = object({ issuer = string, audience = string, jwks_url = string, client_id = string })
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "az_count" {
  type    = number
  default = 2
}

variable "single_nat_gateway" {
  type    = bool
  default = false
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "db_multi_az" {
  type    = bool
  default = false
}

variable "db_backup_retention_days" {
  type    = number
  default = 7
}

variable "redis_nodes" {
  type    = number
  default = 1
}

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "services_enabled" {
  type        = bool
  default     = false
  description = "Keep false for the first apply; turn on after secrets are set and the first images are pushed."
}

variable "sizing" {
  type = map(object({ cpu = number, memory = number, min = number, max = number }))
  default = {
    api    = { cpu = 512, memory = 1024, min = 2, max = 6 }
    worker = { cpu = 512, memory = 1024, min = 1, max = 1 }
    web    = { cpu = 512, memory = 1024, min = 2, max = 6 }
    slack  = { cpu = 256, memory = 512, min = 1, max = 1 }
    teams  = { cpu = 256, memory = 512, min = 1, max = 1 }
    clamav = { cpu = 1024, memory = 4096, min = 1, max = 1 }
  }
}

variable "app_env" {
  type        = map(string)
  default     = {}
  description = "Extra non-secret application settings (SMTP_HOST, SMTP_FROM, LLM_ENABLED, HIBP_USER_AGENT, ...)."
}

variable "secret_recovery_days" {
  type    = number
  default = 30
}

variable "alert_emails" {
  type        = list(string)
  default     = []
  description = "Who receives alarms and cost alerts. Each address must confirm the subscription."
}

variable "monthly_budget_usd" {
  type        = number
  default     = 0
  description = "Monthly cost alert amount in US dollars; 0 turns it off."
}

variable "github_repository" {
  type        = string
  default     = ""
  description = "owner/repository that may deploy to this environment through GitHub Actions. Empty creates no deploy roles."
}

variable "github_environment" {
  type        = string
  default     = ""
  description = "GitHub environment name for this stack (staging or production)."
}

variable "create_github_oidc_provider" {
  type        = bool
  default     = true
  description = "Set false if this AWS account already has the GitHub OIDC provider."
}

variable "image_pull_environments" {
  type        = list(string)
  default     = []
  description = "GitHub environments that may pull images from this registry (staging allows production)."
}
