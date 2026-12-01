# B6 API Key Watch - plan (awaiting approval)

Pictures: `docs/mockups/b6-*.png` (mockups, not built). Pictures of the UI that exists today: `docs/screenshots/`.

## What it is
A list of the access keys and app credentials in the customer's connected accounts, with plain flags and owners, so old, unused, over-powered or ownerless keys get cleaned up.
We read **metadata only** (names, ids, dates, permissions). We never read, store or log a secret value.

## Flags (each becomes a finding in the shared layer, module `keys`)
| Flag | Rule (defaults, per-tenant adjustable) | Severity |
|---|---|---|
| Unused | no use for 90+ days | high (admin-level: critical) |
| Too old | older than the rotation age, default 90 days | medium |
| Over-privileged | AWS: AdministratorAccess or `*:*`; Microsoft 365 app: tenant-wide write permissions (e.g. Directory.ReadWrite.All, Mail.ReadWrite); Google: broad admin scopes | high |
| No owner | nobody assigned | low (raised to medium if also over-privileged) |

## Sources
1. **AWS IAM** - reuses the Cloud Watchdog connection and its read-only role (the IAM list/get calls are already covered by SecurityAudit; no new role, no write access). Only the access-key *id* masked to `AKIA...7Q2F` plus a hash is kept.
2. **Microsoft 365 apps** - Graph `Application.Read.All` (read-only): app registrations, credential expiry dates, granted permissions.
3. **Google Workspace** - Admin SDK Directory: third-party OAuth apps and their scopes (read-only scopes).
4. **GitHub** (optional, listed in the plan) - see question 2.
All behind an interface with fake implementations; tests never call real services.

## Owners and reminders
Admin assigns an owner (a user in the tenant). Rotation reminders go to the owner through the existing notification queue (email, plus chat where connected); a reminder is sent once per due period, not daily.

## Disable = approval flow (hard rules 1, 5, 6)
"Request disable" creates an `ActionRequest` with the owner's manager as approver (no self-approval, 24 h expiry, escalate to a human if there is no manager). Audit rows for request, approval, decision. See question 1 for what happens after approval.

## Data model (one migration, 0019)
`key_sources` (tenant, type, status, last_synced), `managed_keys` (tenant, source, masked id, id hash, name, kind, created, last_used, privilege level, owner user, status; unique per tenant+source+hash; no column that can hold a secret), plus tenant settings for the two thresholds. Every query filters by `tenant_id`.

## Build order (each commit tested and pushed)
1. Models, migration, flag engine and rotation/age maths, with fixtures.
2. Source adapters and fakes: AWS IAM, Microsoft 365 apps, Google apps; failure of the external API leaves the previous inventory and records a scan failure.
3. API: inventory, filters, owner, thresholds, reminders, request-disable (approval), findings into B0, daily job, plan gate (pro/msp).
4. Web: "API keys" page (inventory, owner picker, request disable), approvals page shows the request, Playwright + axe.
5. Docs, status file, README, CI unaffected.

## Tests required (per project rules)
Happy path; permission failure (non-admin, plan without module); tenant isolation on every endpoint; external-API failure per source; a guard test that no column or log line can hold a secret; disable never happens without an approved `ActionRequest`; self-approval refused.

## Questions for you (my recommendation first)
1. **What does "disable" do after approval?** Recommended: v1 does **not** call AWS/Microsoft/Google to change anything (it keeps the read-only rule): the approved request marks the key "disable approved" and shows exact console/CLI steps for the customer's admin to run; we then confirm it from the next scan. Alternative: an optional, separate, explicitly opted-in write role used only for approved requests - more convenient but breaks "read-only everywhere" unless you decide it should.
2. **GitHub in v1?** Recommended: not in v1 (needs an OAuth app and more scopes). Add after the three identity/cloud sources.
3. **Defaults:** unused 90 days, rotation age 90 days, both adjustable per company. OK?

---
## Upcoming after B6 (mockups only)
- B7 Backup Restore Verifier: `docs/mockups/b7-backup-verifier.png`
- B8 AI Agent Firewall: `docs/mockups/b8-agent-firewall.png`
