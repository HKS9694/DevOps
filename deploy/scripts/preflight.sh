#!/usr/bin/env bash
# Checks a settings file (KEY=value lines) before you start anything. It NEVER prints a value, only the names that are wrong.
# Usage: scripts/preflight.sh path/to/.env [level]      level: 1 = backend only, 2 = backend + dashboard (default)
set -uo pipefail
file="${1:-}"; level="${2:-2}"
[[ -f "$file" ]] || { echo "usage: $0 path/to/.env [1|2]"; exit 2; }

get() { grep -E "^[[:space:]]*$1=" "$file" | tail -1 | cut -d= -f2- | sed -e 's/^["'\'']//' -e 's/["'\'']$//'; }
bad=0
fail() { echo "  PROBLEM: $1"; bad=1; }
placeholder() { [[ "$1" =~ ^(CHANGE_ME|changeme|REPLACE|TODO|xxx|\<.*\>)$ ]] || [[ "$1" == *CHANGE_ME* ]] || [[ "$1" == *"<"*">"* ]]; }

need() {  # need NAME [min_length]
  local v; v="$(get "$1")"
  if [[ -z "$v" ]]; then fail "$1 is missing or empty"; return; fi
  if placeholder "$v"; then fail "$1 still has a placeholder value"; return; fi
  if [[ -n "${2:-}" && ${#v} -lt $2 ]]; then fail "$1 is shorter than $2 characters"; fi
}

echo "Level $level check of $file (values are never shown)"
db="$(get DATABASE_URL)"; dbh="$(get DB_HOST)"
if [[ -z "$db" && -z "$dbh" ]]; then fail "set DATABASE_URL, or DB_HOST + DB_USER + DB_PASSWORD + DB_NAME (without them the backend uses a local SQLite file)"; fi
if [[ "$db" == sqlite* ]]; then fail "DATABASE_URL is SQLite: use PostgreSQL in a deployment"; fi
[[ -n "$db" ]] && placeholder "$db" && fail "DATABASE_URL still has a placeholder value"
if [[ -n "$dbh" ]]; then need DB_USER; need DB_PASSWORD; need DB_NAME; fi
need ADMIN_TOKEN 32
need ENCRYPTION_KEY 43
key="$(get ENCRYPTION_KEY)"
if [[ -n "$key" ]] && ! python3 -c 'import base64,sys; k=sys.argv[1].encode(); assert len(base64.urlsafe_b64decode(k))==32' "$key" 2>/dev/null; then fail "ENCRYPTION_KEY is not a valid Fernet key (32 bytes, URL-safe base64): use scripts/gen-secrets.sh"; fi
if [[ "$level" -ge 2 ]]; then
  need BOT_SERVICE_TOKEN 32
  need BACKEND_URL
  need APP_URL
  need AUTH_SECRET 32
  if [[ -n "$(get SMTP_HOST)$(get ALERT_MAX_ATTEMPTS)" && -z "$(get PUBLIC_WEB_URL)$(get APP_URL)" ]]; then fail "email or alerts are on but APP_URL is not set (links in messages need it)"; fi
  need OIDC_ISSUER
  need OIDC_CLIENT_ID
  need OIDC_AUDIENCE
  app="$(get APP_URL)"
  if [[ -n "$app" && "$app" != https://* && "$app" != http://localhost* && "$app" != http://127.0.0.1* ]]; then fail "APP_URL should start with https:// (plain http only works on localhost)"; fi
  [[ "$(get OIDC_INSECURE_HTTP)" == "true" ]] && echo "  NOTE: OIDC_INSECURE_HTTP=true is for a developer machine only, never production"
fi
# Owner console (optional): a path that is too weak is refused; one half set without the other is a note
ocp="$(get OWNER_CONSOLE_PATH)"; oem="$(get OWNER_EMAILS)"
if [[ -n "$ocp" ]] && ! [[ "$ocp" =~ ^[a-z0-9]{16,64}$ ]]; then fail "OWNER_CONSOLE_PATH must be 16 to 64 lowercase letters and digits (scripts/gen-secrets.sh prints one)"; fi
if [[ -n "$ocp" && -z "$oem" ]]; then echo "  NOTE: OWNER_CONSOLE_PATH is set but OWNER_EMAILS is empty: nobody can use the owner console"; fi
if [[ -z "$ocp" && -n "$oem" ]]; then echo "  NOTE: OWNER_EMAILS is set but OWNER_CONSOLE_PATH is empty: the owner console is off"; fi
[[ -n "$(get REDIS_URL)" ]] || echo "  NOTE: REDIS_URL is empty: fine for a first look; set it (and run a worker) for scans and schedules"
[[ -n "$(get SMTP_HOST)" ]] || echo "  NOTE: SMTP_HOST is empty: alerts and emails stay queued until it is set"
if [[ $bad -eq 0 ]]; then echo "OK: nothing wrong found"; else echo "Fix the problems above and run again."; fi
exit $bad
