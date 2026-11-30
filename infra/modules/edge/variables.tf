variable "name" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "public_subnet_ids" {
  type = list(string)
}

variable "workloads_security_group_id" {
  type        = string
  description = "Application tasks. The load balancer is allowed to reach only the listed ports on it."
}

variable "certificate_arn" {
  type        = string
  description = "ACM certificate (issued and DNS-validated by you) covering app_host and bots_host."
}

variable "app_host" {
  type        = string
  description = "Dashboard host name, for example app.example.com."
}

variable "bots_host" {
  type        = string
  description = "Host name that Slack and Microsoft Teams call, for example bots.example.com."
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

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "global_rate_limit" {
  type        = number
  default     = 2000
  description = "Requests per 5 minutes from one IP address before it is blocked (all paths)."
}

variable "sensitive_rate_limit" {
  type        = number
  default     = 100
  description = "Requests per 5 minutes from one IP to sign-in and the public free-check endpoints."
}

variable "upload_path_regex" {
  type        = string
  default     = "^/compliance/[0-9]+/evidence$"
  description = "The only path allowed to carry a request body over 8 KB (evidence upload)."
}

variable "tags" {
  type    = map(string)
  default = {}
}
