variable "name" {
  type = string
}

variable "region" {
  type = string
}

variable "secret_names" {
  type = list(string)
  default = [
    "ENCRYPTION_KEY",
    "ADMIN_TOKEN",
    "BOT_SERVICE_TOKEN",
    "AUTH_SECRET",
    "OIDC_CLIENT_SECRET",
    "ANTHROPIC_API_KEY",
    "HIBP_API_KEY",
    "SMTP_PASSWORD",
    "FREE_SCAN_PEPPER",
    "SLACK_SIGNING_SECRET",
  ]
  description = "Application secrets that an operator fills in by hand."
}

variable "key_deletion_window_days" {
  type    = number
  default = 30
}

variable "secret_recovery_days" {
  type        = number
  default     = 30
  description = "How long a deleted secret can be recovered (7 to 30)."
  validation {
    condition     = var.secret_recovery_days >= 7 && var.secret_recovery_days <= 30
    error_message = "Use 7 to 30 days."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}
