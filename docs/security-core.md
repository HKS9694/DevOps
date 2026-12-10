# Product B core: the shared security layer (B0)

Every Product B module reports into one layer, so the dashboard, the advisory risk score and the notifications work the
same for all of them. Advisory information only: nothing here is a guarantee, a certification or a compliance result.

## What it holds (tables)
| Table | Purpose |
|---|---|
| `security_findings` | One issue per tenant, module and dedupe key: severity (low/medium/high/critical), plain-language why and fix, status (open, acknowledged, fixed, ignored), first/last seen, an optional automatic-fix action |
| `security_alerts` | A notification queued or sent for findings (email or chat; instant or digest), with a reason code if it failed |
| `security_scans` | One row per module run: status, new and open counts, reason code |
| `verified_assets` | Domains and AWS accounts the tenant has proven it owns (mirrored from the verification flows) |
| `risk_scores` | History of the advisory score |
| `tenants.plan` | free, starter, pro or msp |

Module detail tables (`exposures`, `watchdog_findings`, ...) stay the source of truth for module detail. The shared layer is
fed by **adapters** (`app/security_core/adapters.py`) and is what the overview page reads.

## Findings
- The same issue seen again updates `last_seen`; it never creates a duplicate. A finding marked **fixed** that is seen again is **reopened** (and alerts again);
  **acknowledged** and **ignored** stay as the person left them. Every status change is audited (`security.finding_status`, never with the dedupe key, which can hold an address).
- `fix_action` says an automated fix exists. Today that is `password_reset` for leaked credentials. The Fix button only creates an **approval request**
  (Product A's `ActionRequest`, approver = the person's manager, no self-approval); nothing changes before approval.

## Advisory risk score
`100 minus points per open finding (critical 25, high 12, medium 4, low 1), at most 40 points per module, never below 0.`
Open and acknowledged findings count; fixed and ignored (accepted risk) do not. History is stored by the daily job. The breakdown shows open findings and points per module.

## Plans
`app/security_core/plans.py`. Free: no module (the public one-time free check needs no plan). Starter: leaked passwords + readiness. Pro and MSP: all modules.
A module is on if the plan includes it **or** we switched it on explicitly for that tenant (the older per-module switches are overrides, handy for pilots). Switching an override off does not
remove a module the plan includes: change the plan. We set plans with `PUT /admin/tenants/{id}/plan` (admin token, audited). Prices and billing are not built.

## Notifications (outbox style)
- Scans only **queue** alerts, in the same transaction as the finding. A delivery step (`security_core/notify.deliver_queued`) sends them and records the outcome.
- **High and critical** findings: an email to every company administrator, at the end of the scan job. Modules that already raise their own ticket and chat message (leaks, cloud) keep doing so; every new module also gets a
  `security_alert` ticket and a Slack/Teams message through the existing bot outbox.
- **Everything else:** one **daily digest** email per administrator (at most about one a day, none when nothing is new).
- A failed email is recorded as failed with a reason code and the finding goes back into the next digest. With no mail server configured (`SMTP_HOST` empty) alerts stay queued, nothing is lost, and they go out once SMTP is configured.
- Emails contain finding titles, the advisory score and a link to the Security overview. No secrets, and only the tenant's own findings (tested, including a forged id list).

## Jobs
| Command | Does | Schedule |
|---|---|---|
| `python -m app.jobs security-daily` | records the score history, queues digests, delivers queued email | daily 05:30 UTC (EventBridge, `infra/modules/scheduler`) |
| `python -m app.jobs security-backfill` | fills the shared layer from existing module data; idempotent, one tenant failing never blocks the rest | once after the migration that adds it, and any time |
| scan jobs (`leaks`, `watchdog`) | publish findings, record scans, queue instant alerts, deliver | as before |

**Upgrading an existing deployment:** deploy (migrations 0016 and 0017 run first), then run `security-backfill` once so older exposures and Cloud Watchdog findings appear in the overview.

## API (tenant admin, at least one module on)
`GET /security/findings` (filters: module, severity, status; paging; `X-Total-Count`), `POST /security/findings/{id}/status`, `POST /security/findings/{id}/fix`,
`GET /security/risk`, `GET /security/risk/history`, `GET /security/scans`; `GET /security/plan` (any signed-in user). Only findings of modules the plan includes are visible.

## Adding a new module (B5 and later)
1. Add the module name to `findings.MODULES` and `plans.ALL` / `PLAN_MODULES`.
2. Report problems with `upsert_finding(db, tenant_id, module, dedupe_key, severity, title, why, fix, ...)`; call `mark_fixed` when a scan no longer sees one.
3. Pass the findings that came back as new to `notify.queue_instant(...)`, and record the run with `adapters.record_scan(...)`.
4. Tests: dedupe, tenant isolation, audit, notification routing (see `tests/test_security_core.py`, `test_security_notify.py`, `test_security_adapters.py`).

## Not covered yet
Billing and prices; white-label/MSP dashboards; a per-user digest preference; email delivery tested only with a fake sender; the readiness module reports through its own page, not as findings.

## EsySecure Watch on its own (no helpdesk tickets, no chat bots)
EsySecure Watch no longer creates helpdesk tickets or uses the EsyIT Slack/Teams bots. It is being separated from EsyIT Manage, which moves to its own repository.
- **Telling the admins:** the shared alerts (email to every administrator, plus any alert destination: Slack, Teams, Jira, ServiceNow, Zoho Desk, webhook).
- **Telling one person:** `app/security_core/messages.py` queues an email in `outbound_messages` (the approver who must decide, the requester when it was decided, the employee whose
  work email appeared in a breach if the company allows it, a key owner, the admin who asked for a test restore). Same outbox rules as the alerts: queued in the same transaction as the
  change, sent by the delivery job, a failed send never loses the change. The only link in such an email is the identity provider's own password-reset page.
- **Approvals:** `ActionRequest.ticket_id` is optional and `summary` holds the one-line, non-secret description the approver sees on the Approvals page (EsySecure Watch menu).
  The rules are unchanged: a named approver, an expiry, no self-approval, every decision audited.
- A test (`tests/test_security_messages.py`) fails if an EsySecure Watch module starts creating tickets or chat notifications again.
