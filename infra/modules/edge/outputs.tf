output "alb_dns_name" {
  value       = aws_lb.this.dns_name
  description = "Point app_host at this (CNAME or alias)."
}

output "alb_zone_id" {
  value = aws_lb.this.zone_id
}

output "alb_arn_suffix" {
  value = aws_lb.this.arn_suffix
}

output "target_group_arns" {
  value = {
    web = aws_lb_target_group.web.arn
  }
}

output "target_group_arn_suffixes" {
  value = {
    web = aws_lb_target_group.web.arn_suffix
  }
}

output "waf_acl_arn" {
  value = aws_wafv2_web_acl.this.arn
}

output "waf_acl_name" {
  value = aws_wafv2_web_acl.this.name
}
