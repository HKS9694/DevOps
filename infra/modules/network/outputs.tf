output "vpc_id" {
  value = aws_vpc.this.id
}

output "vpc_cidr" {
  value = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  value = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "nat_public_ips" {
  value       = aws_eip.nat[*].public_ip
  description = "Outbound addresses of the platform, for customers who allow-list by IP."
}

output "workloads_security_group_id" {
  value = aws_security_group.workloads.id
}
