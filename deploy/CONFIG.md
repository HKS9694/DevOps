# Settings reference

All settings are environment variables. Nothing is read from files or from the browser. The full annotated list with
defaults is `.env.example` at the repository root; this page says **which part needs what**, and what the minimum is.
"Required" means the part does not work (or answers an error) without it. Generate secrets with `scripts/gen-secrets.sh`.

Secrets are marked **secret**: keep them in your platform's secret store (or a private `.env` file on one server), never in git.

## Backend (api, worker, migrate and the scheduled jobs all use the same settings)
| Setting | Required? | What it is |
|---|---|---|
| `DATABASE_URL` **or** `DB_HOST` + `DB_USER` + `DB_PASSWORD` + `DB_NAME` (+ `DB_PORT`, `DB_SSLMODE`) | **Required** | PostgreSQL 16. `DATABASE_URL` looks like `postgresql+psycopg2://user:password@host:5432/name`. With the `DB_*` form the password is escaped for you and TLS is required unless `DB_SSLMODE` says otherwise. If neither is set the backend silently uses a local SQLite file: never do that in a deployment |
| `ADMIN_TOKEN` (**secret**) | **Required** | Protects `/admin/*` (create companies, switch products on, assign staff). Unset: `/admin/*` answers 503 |
| `ENCRYPTION_KEY` (**secret**) | **Required** | Encrypts stored customer credentials. **Back it up; losing it makes them unreadable.** Must be identical on the api, worker, jobs and both bots |
| `BOT_SERVICE_TOKEN` (**secret**) | For Slack or Teams | Shared secret between the bots and the api. Unset: `/bot/*` answers 503 |
| `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL` | For dashboard sign-in | How the api verifies login tokens. Unset: bearer login is off. `OIDC_JWKS_URL` defaults to Keycloak's path |
| `OIDC_ROLES_CLAIM`, `OIDC_STAFF_ROLE` | Optional | Where roles are in the token (default `realm_access.roles`) and which role marks your own staff (default `it-staff`) |
| `OIDC_OWNER_ROLE`, `OWNER_EMAILS`, `OWNER_REAUTH_SECONDS` | Optional | The platform owner's console API (`/owner/*`). Needs the role (default `platform-owner`) **and** an email in the comma-separated `OWNER_EMAILS` allowlist; empty allowlist means nobody is an owner. Changes need a sign-in within `OWNER_REAUTH_SECONDS` (default 3600) |
| `REDIS_URL` | For the worker | Job queue. Set it on the **api too** so it queues scans; unset, the api runs a scan inside the request (local development only) |
| `LOG_LEVEL` | Optional | `INFO` by default |

### Backend: optional features
| Feature | Settings |
|---|---|
| Free breach check on the website | `FREE_SCAN_PEPPER` (**secret**, 16+ characters), `HIBP_API_KEY` (**secret**), `SMTP_*`, `PUBLIC_WEB_URL`, `FREE_SCAN_TRUST_XFF=1` only when the api sits behind the dashboard/your proxy (the right-most `X-Forwarded-For` is then the visitor), plus `FREE_SCAN_PER_*` limits |
| Email (alerts, digest, enquiries, free check) | `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_USER`, `SMTP_PASSWORD` (**secret**), `SMTP_FROM`, `PUBLIC_WEB_URL` (link in the emails). Without `SMTP_HOST`, emails stay queued |
| Website enquiry form | `ENQUIRY_NOTIFY_EMAIL` (empty: enquiries are only stored), `ENQUIRY_PER_IP_HOUR`, `ENQUIRY_PER_EMAIL_DAY`, `ENQUIRY_DAILY_BUDGET` |
| Leaked-password alerts | `HIBP_API_KEY` (**secret**), `HIBP_USER_AGENT`, `LEAKS_MODE`, `LEAKS_MAX_LOOKUPS`, `LEAKS_PACE_SECONDS` |
| AI sorting of requests | `LLM_ENABLED=true`, `ANTHROPIC_API_KEY` (**secret**), `LLM_MODEL`, `LLM_TIMEOUT_SECONDS`, `LLM_CONFIDENCE_THRESHOLD`, `LLM_MONTHLY_TOKEN_CAP`. Each company must also opt in. Off by default |
| Cloud Watchdog, AWS | `WATCHDOG_AWS_ACCOUNT_ID` (your AWS account id; customers' read-only roles trust it) and AWS credentials from the platform's default chain that may only `sts:AssumeRole`. For the one-click "Launch stack in AWS" button also `WATCHDOG_TEMPLATE_URL` (an https S3 link to the role template) and optionally `WATCHDOG_ROLE_NAME` ([`docs/aws-saas-onboarding.md`](../docs/aws-saas-onboarding.md)) |
| Cloud Watchdog, Azure | Nothing extra: the customer's own app registration is stored encrypted per company |
| Cloud Watchdog, scans | `PROWLER_BIN` (default `prowler` on PATH; see the README about the image), `WATCHDOG_SCAN_TIMEOUT` (1200), `WATCHDOG_DEFAULT_REGIONS`, `WATCHDOG_MIN_SCAN_HOURS` (6), `WATCHDOG_SCHEDULE_JITTER_MINUTES` (5), `SCHEDULE_TICK_MAX_PER_RUN` (200), `WATCHDOG_BILL_JUMP_PCT`, `WATCHDOG_BILL_JUMP_MIN_USD` |
| Cloud Watchdog, one container per scan (AWS ECS only) | `WATCHDOG_ECS_CLUSTER`, `WATCHDOG_SCANNER_TASK`, `WATCHDOG_SCANNER_SUBNETS`, `WATCHDOG_SCANNER_SECURITY_GROUP`, `WATCHDOG_RESULTS_BUCKET` (Terraform sets these) |
| Readiness evidence uploads | An evidence store **and** a virus scanner, or uploads are refused: `COMPLIANCE_S3_BUCKET` + `COMPLIANCE_KMS_KEY_ID` (or `COMPLIANCE_EVIDENCE_DIR`, development only) and `CLAMD_HOST` + `CLAMD_PORT`; limits `COMPLIANCE_MAX_UPLOAD_MB`, `COMPLIANCE_TENANT_MAX_MB` |
| Quality score | `QA_SLA_MINUTES` (240) |
| Teams hosts | `TEAMS_SERVICE_URL_HOSTS` (same value on the api and the Teams bot) |

## Dashboard and company website (`web`)
| Setting | Required? | What it is |
|---|---|---|
| `BACKEND_URL` | **Required** | Where the dashboard reaches the api (server to server), e.g. `http://api:8000` |
| `APP_URL` | **Required** | The public address of the dashboard, e.g. `https://app.example.com`. Used for the sign-in redirect and the cookie; never taken from the request |
| `AUTH_SECRET` (**secret**) | **Required** | 32+ random characters; seals the session cookie |
| `ESYIT_MANAGE_ENABLED` | Optional (dashboard) | `true` (default) or `false`. `false` hides EsyIT Manage: the website says "coming later", the login offers only EsySecure Watch, and the dashboard drops Tickets, Approvals and Quality report (Settings moves into the EsySecure Watch menu). Nothing is deleted, and the api and chat bots keep working; set it back to `true` to bring it back |
| `OWNER_CONSOLE_PATH` | Optional (dashboard) | The secret path of the owner console, 16-64 lowercase letters and digits (`gen-secrets.sh` prints one). Empty or invalid: the console is off and every owner URL is an ordinary 404. Not linked anywhere; keep it private like a password |
| `OIDC_ISSUER` | **Required** | Your identity provider's address |
| `OIDC_CLIENT_ID` | **Required** | The client id registered there (e.g. `it-web`) |
| `OIDC_CLIENT_SECRET` (**secret**) | Recommended | Confidential client. Empty: public client with PKCE |
| `OIDC_SCOPE` | Optional | `openid profile email` |
| `OIDC_INSECURE_HTTP` | Never in production | `true` only for a plain-HTTP identity provider on a developer machine |
| `SITE_CONTACT_EMAIL` | Optional | Shown in the website footer and contact page. Empty: not shown |

**Checked:** with fewer than the five required settings the public pages return an error, not just the sign-in. The five do not
need the identity provider to be reachable for the website pages to render; signing in does.

## Slack bot
`BACKEND_URL` (the api), `BOT_SERVICE_TOKEN` and `ENCRYPTION_KEY` (same as the backend), `SLACK_SIGNING_SECRET` (**secret**),
`PORT` (3000), `HEALTH_PORT` (3001). `SLACK_APP_TOKEN` switches to Socket Mode for local development only.
Per-company bot tokens are **not** settings: they are stored encrypted through the admin API ([`docs/slack-setup.md`](../docs/slack-setup.md)).

## Teams bot
`BACKEND_URL`, `BOT_SERVICE_TOKEN`, `ENCRYPTION_KEY` (same as the backend), `PORT` (3978), `TEAMS_SERVICE_URL_HOSTS` (optional).
Per-company bot credentials are stored encrypted through the admin API ([`docs/teams-setup.md`](../docs/teams-setup.md)).

## Generating and checking values
```
scripts/gen-secrets.sh            prints fresh values for every secret above (to your terminal only)
scripts/preflight.sh path/to/.env checks a settings file: required values present, secrets long enough, no placeholders left, no values printed
```
