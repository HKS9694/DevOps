# Copy to staging.tfvars (git-ignored) and fill in. No secrets belong here: they are set in Secrets Manager.
region          = "ap-south-1"
app_host        = "app.example.com"
bots_host       = "bots.example.com"
certificate_arn = "arn:aws:acm:ap-south-1:111111111111:certificate/00000000-0000-0000-0000-000000000000"
oidc = {
  issuer    = "https://login.example.com/realms/helpdesk"
  audience  = "it-api"
  jwks_url  = "https://login.example.com/realms/helpdesk/protocol/openid-connect/certs"
  client_id = "it-web"
}
# Leave false until secrets are set and the first images are pushed (see docs/deployment.md).
services_enabled = false
app_env = {
  SMTP_HOST            = ""
  SMTP_FROM            = ""
  SITE_CONTACT_EMAIL   = "" # shown on the public website
  ENQUIRY_NOTIFY_EMAIL = "" # where website enquiries are emailed (empty = stored only)
  OWNER_EMAILS         = "" # your own email: with the platform-owner role it makes you the owner (docs/owner-console.md)
  OWNER_CONSOLE_PATH   = "" # the secret path of the owner console: 16-64 lowercase letters and digits; empty = console off
}

# Who gets alarms (each must confirm the email) and an optional monthly cost alert in USD (0 = off).
alert_emails       = ["oncall@example.com"]
monthly_budget_usd = 0

# The repository allowed to deploy here through GitHub Actions (OIDC, no stored keys). Empty creates no deploy role.
github_repository = "your-org/your-repo"
# Set false if this AWS account already has the GitHub OIDC provider (it is one per account).
create_github_oidc_provider = true
