#!/usr/bin/env bash
# Prints fresh values for every secret the platform needs, as KEY=value lines, to your terminal only.
# Nothing is written to a file and nothing is sent anywhere. Copy the lines into your secret store (or a private .env file).
# Needs only python3 (or openssl for the random strings). ENCRYPTION_KEY is a Fernet key: 32 random bytes, URL-safe base64.
set -euo pipefail

rand() {  # a long URL-safe random string
  if command -v python3 >/dev/null 2>&1; then python3 -c 'import secrets;print(secrets.token_urlsafe(48))'
  else openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n'; echo; fi
}
hex() {  # letters and digits only: safe inside a database URL without escaping
  if command -v python3 >/dev/null 2>&1; then python3 -c 'import secrets;print(secrets.token_hex(20))'
  else openssl rand -hex 20; fi
}
fernet() {
  if command -v python3 >/dev/null 2>&1; then python3 -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
  else openssl rand 32 | base64 | tr '+/' '-_'; fi
}

echo "# Generated $(date -u +%Y-%m-%dT%H:%MZ). Store these safely. Back up ENCRYPTION_KEY: losing it makes stored customer credentials unreadable."
echo "ADMIN_TOKEN=$(rand)"
echo "ENCRYPTION_KEY=$(fernet)"
echo "BOT_SERVICE_TOKEN=$(rand)"
echo "AUTH_SECRET=$(rand)"
echo "FREE_SCAN_PEPPER=$(rand)"
echo "OWNER_CONSOLE_PATH=$(hex)"
echo "POSTGRES_PASSWORD=$(hex)"
echo "# Not generated (they come from other services): OIDC_CLIENT_SECRET, SLACK_SIGNING_SECRET, HIBP_API_KEY, ANTHROPIC_API_KEY, SMTP_PASSWORD"
