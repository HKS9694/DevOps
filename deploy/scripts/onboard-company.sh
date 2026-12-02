#!/usr/bin/env bash
# Command-line fallback for creating a company (the owner console on the website is the normal way).
# Usage: ADMIN_TOKEN=... scripts/onboard-company.sh API_URL "Company name" admin@company.com [free|starter|pro|msp]
# Creates the company and its first administrator, sets the plan, and prints the company id and plan.
# The company's API key (which the API returns once) is discarded here on purpose: the administrator signs in and makes their own.
set -euo pipefail
api="${1:-}"; name="${2:-}"; email="${3:-}"; plan="${4:-free}"
[[ -n "$api" && -n "$name" && -n "$email" ]] || { echo "usage: ADMIN_TOKEN=... $0 API_URL \"Company name\" admin@company.com [free|starter|pro|msp]" >&2; exit 2; }
[[ -n "${ADMIN_TOKEN:-}" ]] || { echo "ADMIN_TOKEN is not set (export it; never put it on the command line)" >&2; exit 2; }
case "$plan" in free|starter|pro|msp) ;; *) echo "plan must be free, starter, pro or msp" >&2; exit 2 ;; esac
case "$api" in
  https://*|http://localhost*|http://127.0.0.1*) ;;
  *) echo "API_URL must start with https:// (plain http only for localhost)" >&2; exit 2 ;;
esac
api="${api%/}"
command -v python3 >/dev/null 2>&1 || { echo "python3 is needed" >&2; exit 2; }

json() { python3 -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }
post() {  # method path body -> prints the response body
  curl -sS --fail-with-body -X "$1" "$api$2" -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" -d "$3"
}

created="$(post POST /admin/tenants "$(json name "$name" admin_email "$email" admin_name Admin)")" || { echo "creating the company failed" >&2; exit 1; }
id="$(printf '%s' "$created" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["id"]))')"
post PUT "/admin/tenants/$id/plan" "$(json plan "$plan")" >/dev/null || { echo "company $id was created but setting the plan failed" >&2; exit 1; }
echo "Created company $id (plan: $plan). Its administrator $email must exist in your identity provider with a verified email."
