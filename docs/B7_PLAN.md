# B7 Backup Restore Verifier - plan (awaiting approval)

Picture: `docs/mockups/b7-backup-verifier.png` (mockup, not built).

## What it is
Read-only checks of whether a company's important AWS systems are really backed up, whether the backups are protected from deletion, and whether a copy
survives the loss of a region. Optionally (explicit opt-in, per run, approved) it proves a backup can actually be restored in a separate sandbox account.
Output: findings (module `backups`), a "ransomware readiness" percentage, a rough recovery-time estimate and a PDF report. Advisory, not a guarantee.

## Discovery (read-only, through the Cloud Watchdog role)
AWS Backup (plans, vaults, recovery points, Vault Lock status), RDS instances and snapshots, EBS volumes and snapshots, DynamoDB, EFS, S3 (versioning, Object Lock).
All calls are List/Describe/Get. The role is re-checked read-only before every run (existing check, fail closed). If the current role lacks a needed read action
the run reports "access_denied" for that service only; the setup docs get a small read-only addition to the role template (no write actions; the existing
read-only test must still pass).

## Checks (each becomes a finding)
| Check | Rule (defaults) | Severity |
|---|---|---|
| Not backed up | critical resource with no backup plan coverage and no snapshot | critical |
| Stale backup | last successful backup older than 26 h (daily) / configurable | high |
| Not protected from deletion | vault without Vault Lock, bucket without Object Lock, or snapshots deletable by the account's normal admins | high |
| No copy in another region | no cross-region copy rule or copied snapshot | medium |
| Backup failures | latest job failed | high |

**Which resources are "critical"?** Default: every RDS instance, DynamoDB table and EFS file system, EBS volumes attached to running instances, and S3 buckets tagged
`critical`. The admin can mark or unmark any resource.

## Readiness percentage and recovery estimate
Readiness = share of critical resources passing all four protection checks, shown with the list of gaps. Recovery time is a **rough estimate** (data size divided by
a documented restore-speed assumption per service, plus fixed start-up time) and is labelled "not measured". A successful test restore replaces it with the measured time for that resource.

## Test restore (opt-in only, hard rules 1, 4, 5, 6)
- Never runs by default, never on a schedule, never in the customer's production account.
- Needs a **separate sandbox connection**: a different AWS account and role (own external ID) that the customer creates and names. Without it the button does not exist.
- Each run is an `ActionRequest` approved by a named approver (no self-approval, 24 h expiry), because it creates billable resources.
- v1 supports **RDS snapshots only**: restore into a temporary instance in the sandbox, check it reaches "available", record the measured time, then delete it. Everything created is tagged and
  a cleanup pass deletes by tag and verifies nothing is left; leftovers raise a finding. A cost cap (size and duration) is checked before starting.
- The sandbox role may only act on resources carrying our tag and only in that account (policy text checked like the read-only role). Fixtures only in tests; nothing is run against real AWS by us.

## Data model (migration 0020)
`backup_resources` (tenant, type, arn, region, critical flag, last backup, protection flags), `backup_scans` reuse the shared `security_scans`, `backup_settings` (freshness hours),
`sandbox_connections` (tenant, account, role arn, encrypted external id, status), `restore_tests` (tenant, resource, action id, status, measured seconds, cleanup state). Every query filters by tenant.

## Build order (each commit tested and pushed)
1. Models, migration, discovery interface with fakes (AWS Backup, RDS, EBS, DynamoDB, EFS, S3), real boto adapter over a fake client.
2. Checks, findings, readiness, recovery estimate.
3. API, daily job (04:00 UTC after keys), PDF report, plan gate (pro/msp).
4. Web "Backups" page, Playwright and axe.
5. Test restore: sandbox connection and checks, approval, run, cleanup and verification.
6. Docs, status, README.

## Tests required
Happy path; permission and plan failure; tenant isolation on every endpoint; AWS failure per service keeps the previous result; read-only role enforcement; **test restore refused without opt-in and
without approval**; cleanup verified and leftover detection; self-approval refused; no secret stored or logged.

## Questions for you (recommendation first)
1. **Test restore in this phase?** Recommended: yes, as commit 5, RDS only, per-run approval, sandbox account only. Alternative: ship checks and report first (commits 1-4, 6) and do test restore as a later phase.
2. **"Critical" resources:** use the default above with an admin override. OK?
3. **Defaults:** backup freshness 26 hours, adjustable; recovery time shown as a labelled rough estimate. OK?
