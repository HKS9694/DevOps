# Read-only role for EsySecure Watch (Cloud Watchdog and Backup Restore Verifier) (Terraform equivalent of aws-readonly-role.yaml).
# Fill in the two variables from the Cloud Watchdog page, apply, then choose "Check role now" (the role ARN is worked out from your account id and the role name).
variable "trusted_account_id" {
  type        = string
  description = "The AWS account id shown on the Cloud Watchdog page."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.trusted_account_id))
    error_message = "Must be a 12-digit AWS account id."
  }
}

variable "external_id" {
  type        = string
  sensitive   = true
  description = "The external id shown on the Cloud Watchdog page, unique to your company."
}

variable "role_name" {
  type        = string
  default     = "EsySecureWatch-ReadOnly"
  description = "The name of the role. Leave it as it is unless the page tells you to change it."
}

resource "aws_iam_role" "watchdog" {
  name                 = var.role_name
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.trusted_account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "sts:ExternalId" = var.external_id } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.watchdog.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy" "extras" {
  name = "watchdog-read-only-extras"
  role = aws_iam_role.watchdog.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:Get*", "iam:List*", "iam:SimulatePrincipalPolicy",
        "ec2:DescribeVolumes", "ec2:DescribeAddresses", "ec2:DescribeInstances",
        "cloudwatch:GetMetricStatistics", "ce:GetCostAndUsage", "ce:GetCostForecast", "ec2:DescribeNatGateways", "elasticloadbalancing:DescribeLoadBalancers", "lambda:ListFunctions",
        # Backup Restore Verifier (read-only: which backups exist and how they are protected)
        "backup:List*", "backup:Describe*", "rds:DescribeDBInstances", "rds:DescribeDBSnapshots", "ec2:DescribeSnapshots",
        "dynamodb:ListTables", "dynamodb:DescribeTable", "elasticfilesystem:DescribeFileSystems",
        "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketTagging", "s3:GetBucketVersioning",
        "s3:GetBucketObjectLockConfiguration", "s3:GetReplicationConfiguration",
      ]
      Resource = "*"
    }]
  })
}

output "role_arn" {
  value = aws_iam_role.watchdog.arn
}
