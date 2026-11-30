output "cluster_name" {
  value = aws_ecs_cluster.this.name
}

output "cluster_arn" {
  value = aws_ecs_cluster.this.arn
}

output "service_names" {
  value = [for k, v in aws_ecs_service.this : v.name]
}

output "task_definition_families" {
  value = { for k, v in aws_ecs_task_definition.this : k => v.family }
}

output "execution_role_arn" {
  value = aws_iam_role.execution.arn
}

output "task_role_arns" {
  value = { for k, v in aws_iam_role.task : k => v.arn }
}

output "log_group_names" {
  value = { for k, v in aws_cloudwatch_log_group.service : k => v.name }
}

output "api_url" {
  value = local.api_url
}

output "jobs_task_definition_arn" {
  value       = aws_ecs_task_definition.jobs.arn
  description = "Run with a command override for scheduled jobs and migrations."
}

output "scanner_task_definition_family" {
  value = aws_ecs_task_definition.scanner.family
}

output "pass_role_arns" {
  value       = [aws_iam_role.execution.arn, aws_iam_role.task["worker"].arn]
  description = "Roles a scheduler must be allowed to hand to the jobs task."
}
