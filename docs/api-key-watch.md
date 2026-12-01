# API Key Watch (B6)

Lists the access keys and app credentials in a company's connected accounts, flags the risky ones in plain language and
lets an admin ask for a key to be disabled through the approval flow. Advisory only: it is not a guarantee that no key is exposed.

## What is read (metadata only, never a secret)
| Source | How | Permission |
|---|---|---|
| AWS IAM access keys | Through the existing Cloud Watchdog role (re-checked read-only before every sync; a writable role means nothing is read) | IAM list/get calls, already inside `SecurityAudit`. No new role |
| Microsoft 365 app credentials | Graph `GET /applications` (names, dates, permissions) | `Application.Read.All` (application) |
| Google OAuth apps | Directory API `users.tokens.list` per user, grouped per app | `admin.directory.user.security`. Google offers **no read-only variant** of this scope; only list calls are made (tested) |
Not in this version: GitHub (needs an OAuth app and more scopes; planned later).

Stored per key: a hash of the identifier, a masked label (`AKIA...K9LM`), name, kind, dates, privilege level, owner. There is no column for a secret
and the full identifier is never kept (tests). Last-use is known only for AWS access keys; for app credentials and OAuth apps it is unknown and
**never reported as "unused"**.

## Flags (defaults 90 days, adjustable 7 to 730 per company)
Not used (critical for admin-level keys, else high) · Needs rotation (medium) · Too much access (high: AdministratorAccess, `*` on `*`, service-wide
wildcards, tenant-wide write permissions in Microsoft 365, broad Google scopes) · No owner (low, medium if powerful). The privilege rules recognise well-known
broad grants; they do not evaluate every possible policy, and the Microsoft permission-id table is maintained by hand (`app/keys/privilege.py`).
Each flag is a finding in the shared layer (module `keys`), so it appears on the Overview page, in the risk score and in alerts. A finding closes by itself when the cause is gone.

## Disable (hard rules 1, 5, 6)
"Request approval to disable" creates an `ActionRequest` of type `disable_key` for the **owner's manager** (24 h expiry, no self-approval; the requesting
admin and the owner cannot approve; no manager or the admin as the only manager means "ask a human"). **Approval does not call AWS, Microsoft or Google.**
It marks the key "disable approved" and gives the company admin the exact console steps to do it by hand; the next sync shows the result. This keeps all
integrations read-only. If you later want one-click disable, it needs a separate, explicitly opted-in write role and its own review.

## Owners and reminders
An admin assigns an owner (a user in the company). The `keys` job sends the owner one reminder per flagged (unused or old) key at most every 30 days.

## Running it
`python -m app.jobs keys` (sync every company with the module, then reminders and delivery), scheduled daily 03:30 UTC in `infra/modules/scheduler`. Admins can also press **Refresh now**.
API: `/security/keys` (list, filters, paging), `/summary`, `/settings`, `/sync`, `/{id}/owner`, `/{id}/disable-request`. Plan: pro and msp.

## Verification done
Backend: flag rules, sources against fakes (AWS IAM client, Graph, Google), sync, findings, owners, reminders, approval flow, permission and plan gates, isolation, failure of each source,
no-secret checks (`tests/test_keys_*.py`). Bot wording (`bots/core`). Browser: `web/e2e/keys.spec.ts`.
**Not done here:** a run against a real AWS account, Microsoft 365 or Google Workspace tenant.
