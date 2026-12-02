"""Plain-language cards for the curated checks: what it is, why it matters, how to fix it. Advisory
wording only; nothing here is a compliance claim. Unknown check ids get a generic card. The ids are
Prowler check ids written from its documentation and not verified against a live run."""
CATALOGUE_VERSION = "2026-12-v1"

GENERIC = {"title": "A cloud configuration check failed",
           "why": "A security or hygiene check reported a problem on this resource.",
           "fix": "Open the resource in the AWS console, review its settings against your policy, and ask your IT provider if unsure."}


def _c(title, why, fix):
    return {"title": title, "why": why, "fix": fix}


CATALOGUE: dict[str, dict] = {
    "s3_bucket_level_public_access_block": _c("Storage bucket can be made public", "Without Block Public Access a mistake in a policy or ACL can expose files to the whole internet.", "S3 > the bucket > Permissions > Block public access: turn on all four settings."),
    "s3_account_level_public_access_blocks": _c("Public access is not blocked account-wide", "Any bucket in the account can be made public by one wrong setting.", "S3 > Block Public Access settings for this account: turn on all four settings."),
    "s3_bucket_policy_public_write_access": _c("Storage bucket allows anyone to write", "Anyone on the internet could upload or overwrite files, including malware.", "S3 > the bucket > Permissions > Bucket policy: remove statements that allow s3:Put* to everyone (*)."),
    "s3_bucket_default_encryption": _c("Storage bucket is not encrypted by default", "Files are stored unencrypted, which weakens protection if storage is accessed improperly.", "S3 > the bucket > Properties > Default encryption: choose SSE-S3 or SSE-KMS."),
    "s3_bucket_secure_transport_policy": _c("Storage bucket allows unencrypted connections", "Data could be read in transit over plain HTTP.", "Add a bucket policy that denies requests where aws:SecureTransport is false."),
    "ec2_securitygroup_allow_ingress_from_internet_to_any_port": _c("Firewall rule open to the internet on all ports", "Anyone on the internet can try to reach every service on the attached servers.", "EC2 > Security groups: remove the rule allowing 0.0.0.0/0 on all ports; allow only the ports and addresses you need."),
    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22": _c("Remote login (SSH) open to the internet", "Attackers constantly scan for open SSH and try stolen or guessed credentials.", "EC2 > Security groups: restrict port 22 to your office/VPN addresses, or use Session Manager instead."),
    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389": _c("Remote desktop (RDP) open to the internet", "Open RDP is a common ransomware entry point.", "EC2 > Security groups: restrict port 3389 to your office/VPN addresses, or use Session Manager instead."),
    "ec2_ebs_volume_encryption": _c("Disk volume is not encrypted", "If a disk or snapshot is copied or shared by mistake, the data is readable.", "Create an encrypted copy (snapshot, copy with encryption, replace the volume) and turn on default EBS encryption."),
    "ec2_ebs_default_encryption": _c("New disks are not encrypted by default", "Future volumes will be unencrypted unless someone remembers to tick the box.", "EC2 > Settings > EBS encryption: enable encryption by default."),
    "ec2_ebs_public_snapshot": _c("A disk snapshot is public", "Anyone can copy this snapshot and read its contents.", "EC2 > Snapshots > Modify permissions: set to Private."),
    "ec2_instance_public_ip": _c("Server has a public IP address", "A directly reachable server is exposed to constant internet scanning.", "Move it behind a load balancer or NAT, or confirm it must be public and keep its firewall tight."),
    "ec2_instance_imdsv2_enabled": _c("Server allows the older metadata service (IMDSv1)", "Some web-app flaws can steal the server's cloud credentials through IMDSv1.", "EC2 > Instance > Actions > Modify instance metadata options: require IMDSv2 (tokens required)."),
    "iam_root_mfa_enabled": _c("Root account has no multi-factor sign-in", "The root user can do anything, including closing the account; a stolen password is enough without MFA.", "Sign in as root > Security credentials > Assign MFA device (a hardware key or authenticator app)."),
    "iam_root_hardware_mfa_enabled": _c("Root account does not use a hardware security key", "A hardware key resists phishing better than an app code.", "Replace the root MFA with a hardware security key."),
    "iam_no_root_access_key": _c("Root account has access keys", "Long-lived root keys give full control if leaked.", "Delete the root access keys; use roles or limited users instead."),
    "iam_avoid_root_usage": _c("The root account was used recently", "The root user can do anything, including closing the account. Day-to-day use of it means everyday work is running with no safety limits, and it is what an attacker with a stolen root password would do.", "Create named administrator users or sign in through single sign-on for daily work, keep the root credentials locked away with MFA, and sign in as root only for the few tasks that need it."),
    "iam_user_mfa_enabled_console_access": _c("A user can sign in without multi-factor", "A stolen or guessed password is enough to get in.", "IAM > Users > the user > Security credentials: assign an MFA device, or move to single sign-on."),
    "iam_password_policy_minimum_length_14": _c("Password policy allows short passwords", "Short passwords are easier to guess or crack.", "IAM > Account settings > Password policy: set minimum length to 14 or more."),
    "iam_user_accesskey_unused": _c("An access key has not been used for a long time", "Forgotten keys are a common source of leaks and are rarely monitored.", "IAM > Users > Security credentials: deactivate then delete the unused key."),
    "iam_rotate_access_key_90_days": _c("An access key is older than 90 days", "Old keys have had more time to leak.", "Create a new key, update the application, then delete the old key."),
    "iam_policy_allows_privilege_escalation": _c("A policy lets a user give themselves more power", "Someone with limited access could make themselves an administrator.", "IAM > Policies: remove the escalation permissions (for example iam:AttachUserPolicy, iam:PassRole on *)."),
    "iam_aws_attached_policy_no_administrative_privileges": _c("Full administrator access is attached", "Administrator access is far more than most people or tools need.", "Replace AdministratorAccess with a narrower policy for the job."),
    "iam_customer_attached_policy_no_administrative_privileges": _c("A custom policy grants full administrator access", "A single leaked credential could do anything in the account.", "Narrow the policy to the specific actions and resources needed."),
    "cloudtrail_multi_region_enabled": _c("Activity logging is not on in all regions", "Without logs you cannot tell what happened after an incident.", "CloudTrail > Trails: create a multi-region trail that logs management events."),
    "cloudtrail_log_file_validation_enabled": _c("Activity logs are not tamper-evident", "Log files could be altered without anyone noticing.", "CloudTrail > the trail > Edit: enable log file validation."),
    "cloudtrail_logs_s3_bucket_is_not_publicly_accessible": _c("The activity-log bucket is public", "Logs reveal how your account is organised and help attackers.", "Make the log bucket private with Block Public Access."),
    "rds_instance_storage_encrypted": _c("Database storage is not encrypted", "Database copies and backups would be readable if accessed improperly.", "Create an encrypted snapshot copy and restore it as a new encrypted database."),
    "rds_instance_no_public_access": _c("Database is reachable from the internet", "Databases exposed to the internet are attacked continuously.", "RDS > Modify: set Public access to No and use a private subnet or VPN."),
    "rds_instance_backup_enabled": _c("Database backups are off", "You could not recover from deletion, corruption or ransomware.", "RDS > Modify: set a backup retention period of at least 7 days."),
    "rds_snapshots_public_access": _c("A database snapshot is public", "Anyone can restore your database from it.", "RDS > Snapshots > Share: remove public sharing."),
    "guardduty_is_enabled": _c("Threat detection (GuardDuty) is off", "Suspicious activity such as stolen credentials in use would go unnoticed.", "GuardDuty > Enable in each region you use."),
    "config_recorder_all_regions_enabled": _c("Configuration history is not recorded everywhere", "You cannot see what changed before a problem started.", "AWS Config > Settings: turn on the recorder in all regions you use."),
    "kms_cmk_rotation_enabled": _c("Encryption key is not rotated", "A long-lived key has more exposure if it is ever compromised.", "KMS > the key > Key rotation: enable automatic rotation."),
    "vpc_flow_logs_enabled": _c("Network traffic is not logged", "You cannot investigate suspicious network connections.", "VPC > the VPC > Flow logs: create a flow log."),
    "efs_encryption_at_rest_enabled": _c("File system is not encrypted", "Shared files are stored unencrypted.", "Create an encrypted file system and copy the data over."),
    "awslambda_function_url_public": _c("A function is callable by anyone", "Anyone on the internet can trigger this code.", "Lambda > the function > Function URL: require IAM authentication or remove the URL."),
    "sns_topics_not_publicly_accessible": _c("A messaging topic is open to everyone", "Anyone could publish to or subscribe to it.", "SNS > the topic > Access policy: remove statements allowing Principal *."),
    "sqs_queues_not_publicly_accessible": _c("A queue is open to everyone", "Anyone could send to or read from it.", "SQS > the queue > Access policy: remove statements allowing Principal *."),
    "elbv2_insecure_ssl_ciphers": _c("Load balancer allows weak encryption settings", "Old protocols can be broken by an attacker on the network.", "EC2 > Load balancers > Listeners: choose a modern TLS security policy."),
    "elbv2_ssl_listeners": _c("Load balancer serves traffic without HTTPS", "Visitors' data and sessions can be intercepted.", "Add an HTTPS listener with a certificate and redirect HTTP to HTTPS."),
    "securityhub_enabled": _c("Security Hub is off", "You lose a single view of security findings across your services.", "Security Hub > Go to Security Hub: enable it."),
    "accessanalyzer_enabled": _c("Access Analyzer is off", "You will not be warned about resources shared outside your account.", "IAM > Access Analyzer: create an analyzer for the account."),
    "ecr_repositories_not_publicly_accessible": _c("A container repository is public", "Anyone can pull your images and may find secrets in them.", "ECR > the repository > Permissions: remove public access."),
    "cloudwatch_log_group_retention_policy_specific_days_enabled": _c("Logs are kept for too short a time", "Logs may be gone before an incident is noticed.", "CloudWatch > Log groups: set retention to at least 365 days where your policy requires it."),
}
CATALOGUE.update({
    "cost_unattached_ebs_volume": _c("Disk is not attached to anything", "You pay for unattached disks every month. The saving shown is a rough estimate from US list prices.", "Check it is not needed, snapshot it if unsure, then delete it in EC2 > Volumes."),
    "cost_unassociated_elastic_ip": _c("Reserved IP address is not in use", "AWS charges for public IP addresses that are not attached. The saving shown is a rough estimate.", "EC2 > Elastic IPs > Release Elastic IP address, if nothing depends on it."),
    "cost_idle_ec2_instance": _c("Server has been nearly idle for two weeks", "An instance with very low CPU use may be forgotten. Saving depends on its size, so no estimate is given.", "Confirm with the owner; stop or downsize it, or take a snapshot and terminate it."),
    "cost_bill_jump": _c("A service's monthly cost jumped", "Costs rose sharply versus the previous month. The amount shown is the rise, a rough estimate based on billed usage.", "Billing > Cost Explorer: group by usage type for that service to find what changed; check for new or forgotten resources."),
})
CURATED_CHECKS = sorted(c for c in CATALOGUE if not c.startswith("cost_"))   # only security checks go to the scanner


def card(check_id: str, provider: str = "aws") -> dict:
    """The card for a check of the given cloud. An unknown id gets that cloud's generic card, never another cloud's."""
    if provider == "azure":
        from app.cloud import azure_catalogue
        return azure_catalogue.CATALOGUE.get(check_id, azure_catalogue.GENERIC)
    return CATALOGUE.get(check_id, GENERIC)
