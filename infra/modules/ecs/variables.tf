variable "name" {
  type = string
}

variable "region" {
  type = string
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "vpc_id" {
  type = string
}

variable "workloads_security_group_id" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "log_retention_days" {
  type    = number
  default = 180
  validation {
    condition     = var.log_retention_days >= 180
    error_message = "Retention must be at least 180 days."
  }
}

# ---- images. The deploy pipeline registers new task definition revisions with image digests; these
# only decide the first revision (a placeholder tag until the first deploy).
variable "repository_urls" {
  type        = map(string)
  description = "Keys: api, web, slack-bot, teams-bot, watchdog-scanner."
}

variable "image_tag" {
  type    = string
  default = "bootstrap"
}

variable "clamav_image" {
  type        = string
  default     = "clamav/clamav:1.4"
  description = "Mirror this into your own registry before production (Docker Hub rate limits)."
}

variable "services_enabled" {
  type        = bool
  default     = false
  description = "False keeps every service at zero tasks. Turn on after secrets are set and the first images are pushed."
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
  description = "Fargate CPU units and memory (MiB) and the task-count range per service."
}

# ---- wiring
variable "target_group_arns" {
  type        = map(string)
  description = "Keys: web, slack, teams."
}

variable "secret_arns" {
  type        = map(string)
  description = "Application secret name to ARN (from the security module)."
}

variable "db" {
  type = object({ host = string, port = number, name = string, username = string, secret_arn = string })
}

variable "redis_url_secret_arn" {
  type = string
}

variable "evidence_bucket" {
  type = string
}

variable "evidence_bucket_arn" {
  type = string
}

variable "scan_results_bucket" {
  type = string
}

variable "scan_results_bucket_arn" {
  type = string
}

variable "app_url" {
  type        = string
  description = "Public dashboard URL, for example https://app.example.com."
}

variable "oidc" {
  type = object({ issuer = string, audience = string, jwks_url = string, client_id = string })
}

variable "watchdog_role_name_prefix" {
  type        = string
  default     = "it-helpdesk-"
  description = "Customers' read-only roles must be named with this prefix. The worker may assume only those."
}

variable "app_env" {
  type        = map(string)
  default     = {}
  description = "Extra non-secret settings for the API, worker and jobs (SMTP_HOST, LLM_ENABLED, HIBP_USER_AGENT, OWNER_EMAILS, OWNER_CONSOLE_PATH, ...). OWNER_CONSOLE_PATH is also given to the dashboard."
}

variable "tags" {
  type    = map(string)
  default = {}
}
