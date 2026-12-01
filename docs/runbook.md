# Runbook

For whoever is on call. Replace every `<...>` and every `[PLACEHOLDER]` with real details **before launch**: contacts, legal
deadlines and who decides. Nothing here is legal advice; have counsel confirm the regulatory steps for each market you serve.

Environment names: `it-helpdesk-staging`, `it-helpdesk-prod`. Region: `ap-south-1` unless you changed it.
Cluster: `<name>-cluster`. Logs: CloudWatch groups `/<name>/<service>` (api, worker, web, slack, teams, clamav, jobs, scanner), 180 days.

## 1. What the alerts mean
| Alarm | Look at |
|---|---|
| `alb-5xx` | `/<name>/api` and `/<name>/web` logs for errors; recent deploy? roll back (section 3) |
| `unhealthy-web / slack / teams` | the service's logs; `aws ecs describe-services`; task keeps restarting? |
| `<service>-cpu / -memory` | traffic spike or a leak; the service scales on CPU; raise `sizing` in Terraform if sustained |
| `db-cpu / db-storage / db-memory / db-connections` | slow queries (Performance Insights), a runaway job, connection leak; storage autoscales up to the ceiling |
| `redis-cpu` | queue backlog; look at the worker |
| `waf-blocked` | attack, or a rule blocking real users: WAF logs (`aws-waf-logs-<name>`) |

## 2. Deploy
Normal path: merge to `main`. CI runs, staging deploys, a reviewer approves production. To redeploy a commit: Actions > Deploy > Run workflow (commit must be on `main`).
Manual (if the pipeline itself is broken), from a machine with deploy-role credentials:
`python infra/scripts/ecs_deploy.py --name <name> --region ap-south-1 --images images.json [--snapshot] --smoke-url https://<app host>/login`
(`images.json` maps api, web, slack-bot, teams-bot, watchdog-scanner to `registry/repo@sha256:...`).

## 3. Roll back
Migrations are backward compatible with the previous release, so a rollback is "redeploy the previous image digests". Do **not** run a down-migration.
1. Find the last good digests: the `images-staging` artifact of the last good Deploy run (or `aws ecr describe-images`).
2. Run the manual deploy command above with that `images.json` (production: omit `--snapshot` only if you are sure no schema change is involved).
3. If a deploy rolled itself back (circuit breaker), the service already runs the previous task definition; the deploy job fails and tells you which service.
4. If a migration was destructive and approved (`# destructive-ok`), a rollback may need a database restore (section 5). Check the migration file first.

## 4. Rotate secrets
Rotating never needs a code change. Update the value, then force a new deployment of the services that read it (`aws ecs update-service --cluster <name>-cluster --service <svc> --force-new-deployment`).
| Secret | Services to restart | Notes |
|---|---|---|
| `ADMIN_TOKEN` | api | update anything that calls the admin API |
| `BOT_SERVICE_TOKEN` | api, slack, teams, worker | restart all together; for a minute bots cannot reach the API |
| `AUTH_SECRET` | web | signs everyone out |
| `OIDC_CLIENT_SECRET` | web | rotate in the identity provider first, then here |
| `SLACK_SIGNING_SECRET` | slack | rotate in Slack, then here |
| `FREE_SCAN_PEPPER` | api | resets free-check rate limits and address hashes (harmless) |
| `ANTHROPIC_API_KEY`, `HIBP_API_KEY`, `SMTP_PASSWORD` | api, worker | revoke the old key at the provider |
| database master password | api, worker, jobs | RDS manages it in Secrets Manager; rotate with `aws secretsmanager rotate-secret`, then restart |
| Redis token | api, worker | change `random_password.redis` (Terraform `-replace`), apply, restart; the queue is briefly unavailable |
| `ENCRYPTION_KEY` | api, worker, slack, teams, jobs | **two-step rotation, never a plain replace** (see below) |
| tenant API keys | none | a company admin rotates it in Settings; or the admin API |
After any rotation, check the alarms and sign in once.

**Rotating `ENCRYPTION_KEY` without losing stored credentials.** The value may list several keys separated by commas, newest first; new data is encrypted with the first and any listed key can decrypt.
1. Generate a new key and **keep the old one**. Set the secret to `NEWKEY,OLDKEY` (no spaces needed) and restart api, worker, slack, teams (and jobs pick it up on the next run).
2. Check the services are healthy, then run the re-encryption job: a one-off task with the command `python -m app.jobs reencrypt` (the `jobs` task definition, started like a migration). It prints `rotated`, `already_current` and `unreadable` counts, is safe to run twice, and audits counts only.
3. `unreadable` must be 0 (a value that no listed key can read is left untouched; find out why before going on).
4. Set the secret to `NEWKEY` only and restart the same services. Keep the old key in your password vault until you are sure no backup needs it: database backups and snapshots still contain values encrypted with the old key.
Evidence files in S3 are protected by the KMS key, which AWS rotates yearly on its own.

## 5. Restore the database
Automated backups (7 days staging, 35 production) allow point-in-time restore. **Rehearse this in staging before you need it.**
1. Stop writes: set `services_enabled = false` and apply (or scale api, worker and bots to 0).
2. Restore into a NEW instance in the same subnet group and security group:
   `aws rds restore-db-instance-to-point-in-time --source-db-instance-identifier <name>-db --target-db-instance-identifier <name>-db-restored --restore-time <UTC time> --db-subnet-group-name <name>-db --vpc-security-group-ids <db sg>`
   (or `restore-db-instance-from-db-snapshot` with a `...-predeploy-<sha>` snapshot).
3. Check the data (connect from a task in the VPC), then point the services at it: register new task definition revisions with `DB_HOST` set to the restored endpoint (and the restored instance's secret for `DB_PASSWORD`), and update the services.
4. Reconcile Terraform afterwards (`terraform import` the restored instance and retire the old one), otherwise the next apply will try to recreate the original.
5. Record what was lost (the gap between the restore time and the incident) and tell affected customers per section 6.

## 6. Security incident response
**Principles:** contain first, preserve evidence, decide who must be told, tell them on time, learn afterwards. Do not delete logs. Do not paste secrets or customer data into chat or tickets.

**Roles** (fill in): Incident lead `[NAME / ROLE]`; Technical lead `[NAME]`; Communications `[NAME]`; Legal `[NAME / FIRM / PHONE]`; Backup for each `[NAMES]`.
Clock: write down the time you first became aware. Every deadline below starts there.

1. **Detect and declare (0 to 30 minutes).** Anyone who suspects an incident tells the incident lead. The lead declares it, opens a private channel, and starts a timeline (UTC, who did what).
2. **Contain (as soon as possible).** Options, least disruptive first: revoke the affected user's or company's integration (the dashboard / admin API); rotate the affected secret (section 4); set the affected service to 0 tasks;
   block an address in the WAF; remove an IAM role's trust. Take an RDS snapshot first if data may change (`aws rds create-db-snapshot`).
3. **Preserve evidence.** Do not restart or delete what you do not have to. Export relevant CloudWatch logs, WAF logs, ALB access logs (S3), VPC flow logs and the audit log table to a restricted location. Note hashes and times.
4. **Assess.** What happened, which companies and which data, whether personal data was involved, whether it is ongoing, how it was found. The audit log (`audit_log`) and the logs above are the sources.
5. **Notify, on the clock.** The deadlines are set by law and contract and differ by place; **confirm every one with counsel**. Starting points to confirm:
   - **CERT-In (India): report notified cyber security incidents within 6 hours of noticing them** (the 2022 directions as I understand them; verify the current directions, the incident types covered and the reporting channel/form). Owner: `[NAME]`. Contact: `[CERT-In reporting details]`.
   - **DPDP Act (India):** intimate the Data Protection Board and affected people of a personal data breach in the prescribed form and time (verify the current rules). Owner: `[NAME]`.
   - **UK / EU GDPR:** notify the supervisory authority within **72 hours** of becoming aware of a personal data breach unless it is unlikely to result in a risk; tell affected people without undue delay if the risk is high. ICO `[contact]`; EU lead authority `[contact]`.
   - **US:** state breach-notification laws (deadlines and triggers vary by state), plus sector rules (HIPAA, GLBA) where they apply. Owner: `[NAME / counsel]`.
   - **Customers (as data processor / service provider):** notify affected company admins promptly, as your contracts require `[CONTRACT CLAUSE / HOURS]`.
   - Where the 6-hour clock is running, send an initial report with what you know and update it; do not wait for a full investigation.
6. **Eradicate and recover.** Fix the cause, rotate every secret that might have been exposed, redeploy from known-good digests (section 3), restore data if needed (section 5), and watch closely.
7. **Review (within a week).** Blameless write-up: timeline, root cause, what worked, what did not, actions with owners and dates. Update this runbook. Tell customers what changed.

**What to collect for the regulator report:** time of detection and of the incident, systems and companies affected, type of incident and data, likely cause, containment taken, contact person, whether other parties are involved.

## 6b. Deleting audit rows (retention or a legal erasure request)
On PostgreSQL the audit log cannot be edited or emptied, and rows can only be deleted deliberately. An operator with database access runs, in ONE transaction:
`BEGIN; SET LOCAL app.audit_purge = 'on'; DELETE FROM audit_log WHERE <exact condition>; COMMIT;`
Record who did it and why (ticket number) outside the database. `UPDATE` and `TRUNCATE` stay forbidden even with the switch. Decide your retention period with counsel first.

## 7. Routine
- **Daily (automatic):** breach scan, cloud scans, purge of free-check data, quality scoring. A failed run is visible in the `jobs` log group; the schedules email nothing by themselves, so check that group weekly.
- **Weekly:** look at the alarms history, the WAF blocked requests and the cost explorer.
- **Monthly:** rotate nothing by default, but confirm the secrets inventory (section 4) is current; check ECR scan results; update pinned versions (Prowler, ClamAV, base images).
- **Quarterly:** restore rehearsal (section 5); review access to the AWS accounts, the GitHub environments and the Terraform state bucket.
- **Tighten egress:** list the hosts the services really call (VPC flow logs and application logs), then replace open egress with an allow-list (a firewall or proxy).
