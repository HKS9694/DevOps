output "alb_dns_name" {
  value       = module.edge.alb_dns_name
  description = "Point app_host and bots_host at this name in DNS."
}

output "nat_public_ips" {
  value       = module.network.nat_public_ips
  description = "Outbound addresses (for customers who allow-list by IP)."
}

output "repository_urls" {
  value = module.registry.repository_urls
}

output "cluster_name" {
  value = module.ecs.cluster_name
}

output "secret_arns" {
  value = module.security.secret_arns
}

output "db_secret_arn" {
  value = module.data.db_secret_arn
}
