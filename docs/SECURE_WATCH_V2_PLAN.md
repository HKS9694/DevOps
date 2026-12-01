# EsySecure Watch v2: multi-cloud Cloud Watchdog (plan, not built)

Status: **saved, on hold.** Start only when the owner says "secure watch v2 go". Per CLAUDE.md, each phase
gets its own short plan (files, tables, tests) and approval before code.

Readiness note: advisory checks only. No guarantee of security or compliance, no "you will save X" claims.

## Goal
Cloud Watchdog is AWS only today. Make it multi-cloud and multi-infra, with security and cost checks on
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

## 1a. Any cloud, any customer (owner requirement)
- The tool must work for any customer's AWS, Azure or GCP account, each connected by the customer with their own
  read-only access, isolated per tenant.
- **Provider plugin contract:** adding another cloud (for example Oracle Cloud, Alibaba, DigitalOcean) means writing
  one new provider (connect, read-only check, security scan, cost scan, check catalogue). Dashboard, score, alerts,
  tickets, schedules and reports work on the normalized finding and need no change. A short "how to add a provider"
  doc and a contract test suite that every provider must pass (run against the fake and against each real one).
- **Bring your own findings (import):** for a cloud we do not support, a customer or MSP can submit findings from
  their own scanner in a fixed JSON format (provider label, resource, check id, severity, region). They flow into the
  same score, alerts and reports, marked "imported, not verified by us". Read-only: we never enter their cloud.
  Needs size limits, schema validation, per-tenant rate limit, no secrets or resource contents accepted, audit row.
- Prowler may cover some other clouds (for example Oracle, Alibaba). From memory, **not verified**; check docs and a
  test account before using it as the engine for a new provider.
- Honest limit: "any cloud" is not instant. Each new provider needs its own auth model, read-only check and test
  account. We build AWS, Azure and GCP first and keep the contract small so the fourth is days, not months.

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
3. GCP: security + cost (with BigQuery export guide).
4. M365/Entra and Google Workspace posture.
5. Kubernetes.
6. Multi-account / MSP view (AWS Organizations, Azure subscriptions, GCP projects).
7. On-prem agent.

Recommendation: do Phase 1 and Azure together, because the interface is only proven by a second provider.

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
