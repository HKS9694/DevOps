variable "name" {
  type        = string
  description = "Prefix for resource names, for example it-helpdesk-staging."
}

variable "region" {
  type        = string
  description = "AWS region, for the VPC endpoint service names."
}

variable "cidr" {
  type        = string
  default     = "10.20.0.0/16"
  description = "VPC range. Subnets are carved out of it."
  validation {
    condition     = can(cidrhost(var.cidr, 0)) && tonumber(split("/", var.cidr)[1]) <= 20
    error_message = "Use a valid CIDR no smaller than /20."
  }
}

variable "az_count" {
  type        = number
  default     = 2
  description = "Number of availability zones (2 or 3)."
  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "Use 2 or 3 availability zones."
  }
}

variable "single_nat_gateway" {
  type        = bool
  default     = false
  description = "One NAT gateway for the whole VPC (cheaper, staging) instead of one per AZ (production)."
}

variable "kms_key_arn" {
  type        = string
  description = "KMS key used to encrypt the flow-log group."
}

variable "log_retention_days" {
  type        = number
  default     = 180
  description = "Log retention. 180 days is the minimum we keep."
  validation {
    condition     = var.log_retention_days >= 180
    error_message = "Retention must be at least 180 days."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}
