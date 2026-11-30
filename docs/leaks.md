# Leaked Password Alert (Product B, module 1)

Advisory readiness information only. Nothing here is a guarantee that an account is, or is not,
compromised, and nothing in the product claims otherwise.

## What it does
1. A company admin adds their email domain and proves ownership with a DNS TXT record
   (`_it-helpdesk-verify.<domain>` = `it-helpdesk-verify=<token>`). One tenant can hold a verified
   domain at a time. If the record disappears, the domain stops being scanned.
2. A daily job (`python -m app.jobs leaks`, or `POST /admin/leaks/run` with the admin token) looks up
   the addresses of **our own users on verified domains** at a licensed breach-data provider
   (Have I Been Pwned, `HIBP_API_KEY`). It never scans a domain or address that has not been proven.
3. New exposures create an alert ticket (category `security_alert`) and notify the company admins.
   Optional, per company, off by default: tell the employee; ask the manager to approve a password
   reset (`ActionRequest`, no self-approval, expiry, normal approval flow); sign the employee out of
   all sessions as part of an **approved** reset.
4. The module is switched on per company by us (`PUT /admin/tenants/{id}/leaks`, admin token), which
   is also the paying gate.

## Free single-address check (public)
`/free-scan` in the dashboard. A visitor enters their own work address and ticks a consent box; we
email a single-use link (30 minutes). Only when they open it and press the button is that one
address looked up. They see a count and a severity band, never breach names or data.
- The link token is in the URL fragment (not sent to a server, not in access logs or referrers) and
  is stored only as a peppered hash. Opening the link does nothing by itself; the check runs on a
  button press (so mail scanners that prefetch links cannot burn it).
- The response to the form is identical whether or not the mailbox exists, can receive mail, or
  is in a breach.
- Limits (all counted in the database, IPs and addresses hashed): per IP (5/hour), per address
  (3/day), per domain (20/day) and a global daily lookup budget (200). Tunable with `FREE_SCAN_*`.
- No CAPTCHA in the app. Put a bot challenge (for example Cloudflare Turnstile) at the edge in front
  of `/api/free-scan` (Phase 10). We never bypass anyone's CAPTCHA or rate limit.
- Behind a proxy: set `FREE_SCAN_TRUST_XFF=1` on the backend only if the backend is reachable solely
  from the dashboard server; the right-most `X-Forwarded-For` entry is then used.

Deviation from the original brief ("scan for that domain"): the free check covers the single
mailbox-verified address only. An unverified domain is never scanned.

## What we store, and for how long
| Data | Where | Kept |
|---|---|---|
| Breach name, date, data-class labels, severity, per address (no passwords, hashes or other leaked values; there is no column that could hold them) | `exposures` | While the company uses the module; deleted with the tenant |
| Domain, DNS token, status | `verified_domains` | Until removed by the admin |
| Free-scan: peppered hash of the address, token hash, count, severity band, consent version/time | `free_scans` | 30 days, then deleted (`python -m app.jobs purge`) |
| Free-scan: the address itself, encrypted | `free_scans.email_enc` | Only until the check runs or the link expires (30 minutes), then cleared |
| Rate-limit counters (peppered hashes, no raw IP or address) | `rate_limit_events` | 2 days |
| Audit entries for tenant actions (`domain.*`, `exposure.*`, `leaks.settings_changed`, tickets, approvals) | `audit_log` (append-only) | Per tenant policy |

The free scan is not tied to a company, so it has no audit-log rows (the log is per tenant); the
`free_scans` table and its 30-day retention are its record. No secrets, tokens or breach data appear
in logs, audit rows or error messages; provider failures surface only as short reason codes.

## Run it
- `python -m app.jobs leaks` daily (cron / scheduler); `python -m app.jobs purge` daily.
- `LEAKS_MODE=emails` (default, per-address lookups, paced by `LEAKS_PACE_SECONDS`, capped by
  `LEAKS_MAX_LOOKUPS` per run, least-recently-checked first) or `domain` (one search per domain; the
  provider requires the domain to be verified with them first).
- A queue interface (`app/queue.py`, RQ implementation + inline fake) exists; Redis and the scheduler
  are wired in Phase 10.

## Permissions needed on customer systems
Alerts and notifications need none. Signing out after an approved reset (opt-in) needs one extra
permission: Microsoft Graph `User.RevokeSessions.All`, Google `admin.directory.user.security`
(see `docs/m365-permissions.md`, `docs/google-permissions.md`). Without it the approved reset fails
and is escalated to a human; no scope is requested for the default flow.

## Not verified / needs a human before launch
- The HIBP adapter was written from the provider's documentation and tested against a fake only,
  never live. Check the API version, rate limits and (importantly) the **terms of use for your
  intended commercial use** before enabling it with a real key.
- Consent text, privacy notice and retention periods are placeholders marked
  `[PLACEHOLDER - pending legal review]`. Have a lawyer review them for each target market (UK GDPR,
  EU GDPR, India DPDP Act) before the public page goes live. This is readiness guidance, not legal advice.
- SMTP delivery (SPF/DKIM/DMARC for the sending domain) and the edge bot challenge are deployment tasks.
