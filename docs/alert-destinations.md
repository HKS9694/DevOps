# Alert destinations: tickets and chat messages for the findings a company chooses

A company administrator opens **Alerts** in EsySecure Watch and adds destinations. Each destination has its own rule (which
areas, how severe) and receives one message or ticket per new finding. Nothing here changes anything in the company's cloud or
identity systems: it only sends to tools the administrator configured. Alerts are advisory information from automated checks.

| Destination | What we do | What the admin enters |
|---|---|---|
| Jira Cloud | create one issue per finding (`POST /rest/api/3/issue`) | site address (`*.atlassian.net`), account email, API token, project key, issue type |
| ServiceNow | create one incident (`POST /api/now/table/incident`; urgency and impact from severity) | instance address (`*.service-now.com`), user, password |
| Zoho Desk | create one ticket (`POST /api/v1/tickets`) after getting a short-lived access token from the refresh token | data centre, organisation id, department id, client id, client secret, refresh token |
| Slack | post a short message | incoming webhook address (`hooks.slack.com`) |
| Microsoft Teams | post an adaptive card | Workflows / webhook address (`*.logic.azure.com`, `*.webhook.office.com`, ...) |
| Webhook | signed JSON `POST` to the company's own https address (Freshservice, PagerDuty, n8n, ...) | address; we show a signing secret once |

## What is sent
Severity, the finding title, the area (for example Cloud Watchdog), the first line of "why it matters" and a link back to the
Security page. Never passwords, tokens, resource contents or breach data. A ticket also carries the line that it is advisory.

## Rules
Per destination: the areas (limited to what the company's plan includes) and the lowest severity (default **high**). A destination can
be paused: alerts that arrive meanwhile wait and go out when it is resumed. Email alerts to administrators are unchanged and continue
in parallel.

## How delivery works
1. When a scan records a new (or reopened) finding, one `alert_deliveries` row per matching destination is written **in the same
   transaction** as the finding.
2. `python -m app.jobs deliver-alerts` (also run after every scan job and by `schedule-tick`, every 5 minutes) sends what is due.
3. Temporary failures (`timeout`, `unreachable`, `rate_limited`, `server_error`) are retried after 1 min, 5 min, 30 min, 2 h, up to
   `ALERT_MAX_ATTEMPTS` (default 5). Permanent ones (`auth_failed`, `not_found`, `bad_request`, `blocked_host`, ...) stop at once.
   A failure never blocks the scan or the other destinations, and the dashboard shows the reason in plain words.
4. One ticket per finding: the ticket reference (for example `SEC-42`) is stored on the delivery row. A finding that was fixed and
   comes back is a new finding and gets a new ticket. Closing a ticket does **not** close the finding (no two-way sync yet).

**Send test** sends a clearly marked test message (for a ticketing tool: a test ticket you can delete) and reports the result at once.

## Safety
- Secrets (API tokens, passwords, webhook addresses, the signing secret) are encrypted with `ENCRYPTION_KEY`, never returned by the
  API (the settings page shows only that one is saved), never logged, never put in the audit log (it records "secret replaced" and the field name).
- Addresses must be `https`, on port 443, with a public name. The named tools must be on the vendor's own domain. Before every call the
  name is resolved and **any** private, loopback or link-local answer refuses the call (`blocked_host`); the connection then goes to the
  checked IP itself, redirects are never followed, the answer is capped at 64 KB and nothing from it is stored.
- Webhook messages carry `X-EsySecure-Timestamp` and `X-EsySecure-Signature: sha256=<HMAC-SHA256 of "<timestamp>.<body>">` with the
  signing secret, so a receiver can verify the sender and refuse old copies.
- Every query filters by `tenant_id`; adding, changing, pausing, testing, removing and each delivery outcome are audited.

## Not verified against the real services
Everything is tested against fakes of the HTTP calls (payload shapes follow each vendor's public API documentation). We could not call
real Jira, ServiceNow, Zoho Desk, Slack or Teams from the development environment. Use **Send test** on first setup. Points most likely to
need adjusting with a real account: Zoho Desk requires a contact on the ticket (we send a placeholder contact named "EsySecure Watch"; some
organisations require an existing contact id), Jira projects with required custom fields reject the create (`bad_request`), and a Teams
Workflows flow must accept the adaptive-card message shape.

## Later
Two-way sync (close the finding when the ticket closes), Slack/Teams interactive buttons, per-user direct messages, self-hosted Jira and
ServiceNow on the customer's own domain (needs an explicit allow-list entry).
