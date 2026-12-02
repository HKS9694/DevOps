# EsySecure Watch v2: Cloud Watchdog on AWS, Azure and GCP, plus later infra (plan, not built)

Status: **Phase 1 (provider boundary and schedules) and Phase 2 (Azure security + cost) built. Phases 3 to 6 (GCP, Microsoft 365 / Google Workspace posture, Kubernetes, on-prem agent) are all **upcoming: deferred by the owner, not cancelled, not started.** Each phase
gets its own short plan (files, tables, tests) and approval before code; the owner says "go" for each. Phase 1 details are in
`docs/cloud-watchdog.md` (Scan schedules), Phase 2 in `docs/connect-azure.md`. Real-account checks (Prowler ids, schedules against live AWS) are still not done.

Readiness note: advisory checks only. No guarantee of security or compliance, no "you will save X" claims.

## Goal
Cloud Watchdog is AWS only today. Make it work on AWS, Azure and GCP first, then Microsoft 365 / Google Workspace posture, Kubernetes and an on-prem agent, with security and cost checks on
AWS, Azure and GCP, and schedules the company controls.

## Decisions made
- Cost checks on **AWS, Azure and GCP** (not AWS only).
- Scans can be scheduled: once or several times a day, weekly, monthly, with a time.
- Schedule time zone is **the company's own time zone** (not UTC). DST changes keep the chosen wall-clock time.
- Everything stays **read-only** on customer systems (hard rule 6). No delete/fix buttons, guides only.

## Open decision
- Minimum gap between scans: today `WATCHDOG_MIN_SCAN_HOURS` = 6. Same for everyone, or per plan
  (for example Starter 2 a day, Pro 6 a day)? Default to 6 hours until the owner decides.

## 1. Design
- `CloudProvider` interface: connect, read-only role check, security scan, `cost_scan()`; fake provider for tests.
- Normalized finding: provider, account/project/cluster id, resource, region, severity, check id.
  Cost findings add a rough saving and a **currency** column (Azure/GCP bills may not be USD).
- Existing AWS code moves behind the interface with no behaviour change; existing tests stay green.
- `cloud_connections` table (provider column); migration moves existing AWS connections.
- Cloud page in the dashboard gets provider tabs/filter.
- A failed security part or cost part gives a partial scan, as today.

## 1a. Scope (owner decision)
- **Clouds: AWS, Azure and GCP only.** Each customer connects their own account with their own read-only access,
  isolated per tenant.
- **Kept, built after the three clouds:** Microsoft 365 / Entra and Google Workspace posture checks, Kubernetes,
  and an on-prem agent.
- Dropped (can be reopened by the owner): other clouds, "bring your own findings" import, multi-account MSP view.
- The `CloudProvider` interface stays, because all of these share one model, schedules and reports. It is not built
  as a public plugin system and there is no "how to add a provider" deliverable.

## 2. Read-only access per provider
| Provider | Connect | Read-only check |
|---|---|---|
| AWS (done) | AssumeRole + external ID | policy text + IAM simulation |
| Azure | app registration, Reader + Security Reader (+ Cost Management Reader for cost) | read role assignments, allow only those roles |
| GCP | service account impersonation / workload identity, Viewer + Security Reviewer (+ billing export read) | read IAM policy |
| Microsoft 365 / Entra | Graph, read permissions only | permission list check |
| Google Workspace | domain-wide delegation, read scopes only | scope list check |
| Kubernetes | read-only kubeconfig / service account | RBAC verbs get/list/watch only |
| On-prem / servers | small agent or read-only scanner inside customer network | later, own design |

## 3. Cost checks on all three clouds
| Check | AWS (done) | Azure | GCP |
|---|---|---|---|
| Unattached disk | EBS | managed disk not attached | persistent disk not attached |
| Unused public IP | Elastic IP | unassociated public IP | reserved external IP not in use |
| Idle VM | CPU <5% for 14 days | Advisor idle/underused VM | Recommender idle VM |
| Bill jump | Cost Explorer, 50% and $100 | Cost Management query | BigQuery billing export |
| Old snapshots | new | new | new |
| Right-sizing | new | Advisor | Recommender |

Caveats to state in docs and UI:
- GCP bill data needs the customer to turn on **billing export to BigQuery** and grant read on that dataset.
  Without it, disk/IP/idle-VM checks still run, bill-jump does not.
- Azure bill data needs the separate **Cost Management Reader** role.
- API cost: AWS Cost Explorer about $0.01 per request; Azure Cost Management has rate limits; GCP BigQuery
  queries have a small charge in the customer's project. Show this on the dashboard.
- Azure Advisor, Resource Graph and GCP Recommender names, roles and fields are from memory and **not
  verified**. Verify on free test accounts before relying on them (same as the AWS Prowler ids still to verify).
- Store only service name, resource id, region, amount, currency. No resource contents, tags or invoice detail.

## 4. Scan schedules
- Options: daily (one or several fixed times, or every N hours), weekly (days + time), monthly (date, "first
  Monday", or "last day"; a month without day 31 runs on its last day).
- Security scan and cost scan have separate schedules (cost is usually weekly or monthly).
- Pause/resume, plus the existing "Scan now" button.
- Table `scan_schedules`: connection, type, frequency, times, days, time zone (company), enabled,
  `next_run_at`, `last_run_at`.
- Scheduler tick every 5 minutes (replaces the daily `watchdog` job in Terraform) queues due scans.
- No overlap: if a scan is running or queued, skip and show "skipped, previous scan still running".
- Missed runs (server down): run once on return, not one per missed slot.
- Random jitter of a few minutes so tenants do not all scan together.
- Guard rails: minimum gap (see open decision); schedule form shows approximate scans per month and cost note.
- Admin-only to change; every change and every scheduled run is audited; tenant-isolation test per endpoint.
- UI: Schedule section on the Cloud page (frequency, times, time zone, next run, recent runs with status).

## 5. Phases (each needs its own plan + approval)
1. Foundation: interface, normalized model, migration, AWS (security + cost) behind it, **schedules**.
2. Azure: security + cost.
3. GCP: security + cost (with BigQuery export guide). **Deferred by the owner (decided later, not cancelled).** The design above stays for when it is picked up; the provider boundary from Phases 1 and 2 already fits a third cloud.
4. Microsoft 365 / Entra and Google Workspace posture checks (read-only; no cost checks). **Upcoming: skipped for now by the owner.**
5. Kubernetes (read-only RBAC; no cost checks at first). **Upcoming: skipped for now by the owner.**
6. On-prem agent (biggest, own design: install, update, outbound-only connection, no inbound ports). **Upcoming: skipped for now by the owner.**

Recommendation: do Phase 1 and Azure together, because the interface is only proven by a second provider.
Cost checks apply to AWS, Azure and GCP only.

## 6. Tests every phase must include
Happy path, permission failure, tenant isolation, external API failure (fake providers only; tests never call
real services), DST and month-end schedule cases, no-overlap, missed-run catch-up.

## 7. Not done / needs a human
- Real test accounts for Azure and GCP, and a real AWS run, to verify check ids, flags and API fields.
- Owner decision on minimum scan gap and plan limits.
- `terraform apply` for the scheduler change is the owner's job.

## Related, separate and also on hold
"EsyIT Manage v2": L1 automation with ticketing-tool integration (Jira first, then Zendesk, Freshdesk, Zoho,
then a customisable connector). Phase 1 is suggest-only internal notes. Start only on "it manage v2 go".
