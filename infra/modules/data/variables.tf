variable "name" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "workloads_security_group_id" {
  type        = string
  description = "The only group allowed to reach the database and the cache."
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

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "db_allocated_storage_gb" {
  type    = number
  default = 50
}

variable "db_max_storage_gb" {
  type        = number
  default     = 200
  description = "Storage autoscaling ceiling."
}

variable "db_multi_az" {
  type    = bool
  default = false
}

variable "db_backup_retention_days" {
  type    = number
  default = 7
  validation {
    condition     = var.db_backup_retention_days >= 7 && var.db_backup_retention_days <= 35
    error_message = "Keep 7 to 35 days of automated backups."
  }
}

variable "deletion_protection" {
  type        = bool
  default     = true
  description = "Keep true in production. Staging may switch it off to allow teardown."
}

variable "db_name" {
  type    = string
  default = "helpdesk"
}

variable "db_username" {
  type    = string
  default = "helpdesk_admin"
}

variable "redis_node_type" {
  type    = string
  default = "cache.t4g.small"
}

variable "redis_nodes" {
  type        = number
  default     = 1
  description = "1 for staging; 2 or more for production (adds a replica and automatic failover)."
  validation {
    condition     = var.redis_nodes >= 1 && var.redis_nodes <= 3
    error_message = "Use 1 to 3 cache nodes."
  }
}

variable "secret_recovery_days" {
  type    = number
  default = 30
}

variable "tags" {
  type    = map(string)
  default = {}
}
