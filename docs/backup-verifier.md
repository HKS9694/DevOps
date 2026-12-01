# Backup Restore Verifier (B7)

Read-only checks of whether a company's important AWS systems are really backed up and protected, a readiness percentage, a rough recovery-time estimate and a
PDF report. Optionally, and only with explicit opt-in and approval, a test restore into a separate sandbox account. Advisory: it is not a guarantee that data can be recovered.

## What is read (List/Describe/Get only)
AWS Backup (protected resources, vaults, recovery points, Vault Lock), RDS instances and snapshots, EBS volumes and snapshots, DynamoDB tables, EFS file systems, S3 (versioning,
Object Lock, replication, tags). It uses the existing Cloud Watchdog role, re-checked read-only before every run. `docs/aws-readonly-role.yaml` (and its copy served by the Cloud page) gained
the extra read actions; a test checks every action in it against the read-only rules. **Customers who connected before this must redeploy the template** to give the new reads; until then the run reports
"access denied" for those services and keeps earlier results (it never invents gaps from a failed read).

## Checks (each a finding in module `backups`)
Not backed up (critical) · last good backup older than 26 h, adjustable 1 to 168 (high) · latest job failed (high) · not protected from deletion: no Vault Lock / Object Lock (high) · no copy in another region (medium).
**Critical resources** by default: every RDS instance, DynamoDB table and EFS file system, EBS volumes in use, and anything tagged `critical` (S3 buckets need the tag). The admin can override any resource.
Readiness = critical resources passing every check. Recovery time = the slowest critical resource (size / documented restore speed + start-up time) plus a 30-minute allowance, **labelled a rough estimate**;
a successful test restore replaces it with the measured time for that resource.

## Test restore (opt-in, per run, approved)
- Needs a **separate sandbox AWS account**: the admin saves its account id, role ARN and region; we show the trust account and a per-company external ID. The account must differ from the checked one.
- The sandbox role is checked as text, fail closed, before every run: reads only, plus `rds:RestoreDBInstanceFromDBSnapshot`, `rds:DeleteDBInstance`, `rds:AddTagsToResource` (and `rds:ModifyDBInstance`), each limited by a tag condition. Anything broader, `NotAction`, or any data-read action is refused. This is a text check, not a proof; it does not model service control policies.
- Each run is an approval request to **another administrator** (24 h, no self-approval; with no second admin the answer is "ask a human"). Approval only schedules the run, after the decision is stored.
- v1: RDS snapshots only, size limit 500 GB, small private instance (`db.t3.medium`), 45-minute timeout. The snapshot must be shared with the sandbox account (and its KMS key, if encrypted). Otherwise the run fails with a clear reason and nothing is created.
- Everything created is named `ithd-rt-<test>-<random>`; cleanup deletes by that prefix (the code refuses to delete anything else), then verifies nothing with the prefix remains. A leftover becomes a **critical finding** with the instance name.
- Never on a schedule; the daily job only starts tests that were approved but never started. The production-account connector is never used during a run (tested).

## Running it
`python -m app.jobs backups` (daily 03:45 UTC in `infra/modules/scheduler`) or **Check now** on the Backups page (once a minute per company). API under `/security/backups` (list, `summary`, `settings`, `sync`, `{id}/critical`, `report`, `sandbox`, `sandbox/verify`, `restore-tests`, `{id}/restore-test`). Plan: pro and msp.

## Verification done
Backend: discovery against fake clients (read calls only), checks, sync, failed-read behaviour, readiness, PDF, permissions, plan gate, isolation, the sandbox policy rules, approval flow, preconditions rechecked at run time (mutation-checked),
success/failure/timeout/leftover paths. Bot wording. Browser: `web/e2e/backups.spec.ts`. **Not done here:** any run against a real AWS account, a real test restore, or a real KMS-encrypted snapshot share.
The browser test cannot complete an approved restore because the test company has one administrator; that path is covered by backend tests with fakes.
