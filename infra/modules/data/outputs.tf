output "db_host" {
  value = aws_db_instance.this.address
}

output "db_port" {
  value = aws_db_instance.this.port
}

output "db_name" {
  value = var.db_name
}

output "db_username" {
  value = var.db_username
}

output "db_secret_arn" {
  value       = aws_db_instance.this.master_user_secret[0].secret_arn
  description = "RDS-managed secret holding the master username and password (JSON)."
}

output "db_security_group_id" {
  value = aws_security_group.db.id
}

output "redis_url_secret_arn" {
  value = aws_secretsmanager_secret.redis_url.arn
}

output "evidence_bucket" {
  value = aws_s3_bucket.this["evidence"].bucket
}

output "evidence_bucket_arn" {
  value = aws_s3_bucket.this["evidence"].arn
}

output "scan_results_bucket" {
  value = aws_s3_bucket.this["scan-results"].bucket
}

output "scan_results_bucket_arn" {
  value = aws_s3_bucket.this["scan-results"].arn
}

output "db_identifier" {
  value = aws_db_instance.this.identifier
}

output "redis_replication_group_id" {
  value = aws_elasticache_replication_group.this.replication_group_id
}
