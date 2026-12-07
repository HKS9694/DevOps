# Cloud Watchdog (Product B, module 2): read-only AWS and Azure checks

Advisory readiness information from automated checks. It is not a certification, an audit result or a
guarantee that an account is secure, and nothing in the product says otherwise. It never changes
anything in a customer's AWS account: there is no auto-fix and no write path.

## How a customer connects
1. We switch the module on for the company (`PUT /admin/tenants/{id}/watchdog`, admin token). This is the paying gate.
2. The company admin opens **Cloud** in the dashboard and enters their AWS account number and (optionally) up to
   six regions. We generate a per-company **external ID** (random, stored encrypted, never logged).
3. They deploy `docs/aws-readonly-role.yaml` (CloudFormation) or `docs/aws-readonly-role.tf` (Terraform), entering our
   AWS account id and their external ID. The role trusts only our account and only with that external ID
   (this stops the "confused deputy" problem: another customer cannot point our service at your account).
4. They paste the role ARN, press **Check role now**, then **Scan now**.

The role = AWS-managed `SecurityAudit` + a small inline policy (`iam:Get*/List*`, `iam:SimulatePrincipalPolicy`,
EC2 `Describe*` for volumes/addresses/instances, `cloudwatch:GetMetricStatistics`, `ce:GetCostAndUsage`, `ce:GetCostForecast`).
We deliberately do **not** use `ViewOnlyAccess` or `ReadOnlyAccess`: they include actions that read data (for
example object contents) that the checks do not need.

## How we make sure the role is read-only
Before connecting **and before every scan** (a customer could widen the role later):
1. **Policy text:** every Allow statement on the role (attached managed and inline policies) may grant only
   `Get*/List*/Describe*/BatchGet*/Lookup*/Search*` style actions plus three named read-only extras, and never an
   action that reads customer data or secrets (`s3:GetObject*`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`,
   `lambda:GetFunction`, ...). `NotAction` and unreadable policies are rejected.
   **One exception:** AWS's own managed policy `arn:aws:iam::aws:policy/SecurityAudit` is recognised by its exact ARN
   and its text is not scanned, because AWS keeps adding actions to it (names such as `Check*`, `Select*`, `Query*`,
   `Validate*`) that a name-based rule cannot tell from writes. A customer-managed or inline policy that merely has
   the same name is scanned like any other. That AWS policy currently includes a few actions that can expose some
   configuration content (for example CloudFormation templates and API Gateway configuration): this is AWS's
   decision, and it is why the template uses `SecurityAudit` and not `ReadOnlyAccess`. The simulation below still has
   to deny every dangerous action whatever the policy contains.
2. **Simulation:** IAM policy simulation of 28 dangerous actions (one per area: create users/keys, change policies,
   assume roles, write/delete storage, run/terminate instances, open firewalls, read secrets, stop logging, ...).
   If any is allowed, the role is rejected.
3. **Fail closed:** if either check cannot run (AccessDenied, throttling, timeout, partial answer) the role is
   treated as not verified and no scan happens.

Limits, stated plainly: simulation does not model everything (for example service control policies), and the policy-text
rule is a heuristic over action names. This is a safety net that catches common mistakes, not a proof. The customer
remains responsible for what they grant.

Short-lived credentials from `AssumeRole` (1 hour) are held in memory and handed to the scan process through its
environment only; they are never stored or logged. Our own AWS identity needs `sts:AssumeRole` and nothing else.

## What runs
- **Security checks:** Prowler, a curated list of about 40 checks (public storage, open firewall ports, root/IAM MFA,
  unencrypted disks and databases, logging off, ...), in the tenant's regions (default `WATCHDOG_DEFAULT_REGIONS`).
  Prowler runs as a separate process with a scrubbed environment (only `AWS_*` credentials), in a throwaway
  directory, with a time limit (`WATCHDOG_SCAN_TIMEOUT`). Its raw output is parsed (check id, resource id, region,
  severity, pass/fail only) and deleted; resource contents and Prowler's detail text are never stored.
  Running each scan in its own container is Phase 10 infrastructure; the runner is an interface for that reason.
- **Cost checks** (read-only EC2/CloudWatch/Cost Explorer): unattached EBS volumes, unassociated Elastic IPs, EC2
  instances with under 5% CPU for 14 days, and services whose bill rose by at least 50% and $100 versus the previous
  complete month (`WATCHDOG_BILL_JUMP_PCT`, `WATCHDOG_BILL_JUMP_MIN_USD`). Savings are rough estimates from US
  list prices. **AWS bills about $0.01 per Cost Explorer API request;** a cost scan makes three (the last two months' bill by service, this
  month so far, and AWS's forecast for the rest of the month), so about $0.03 per cost scan.
- A scan is queued (`POST /security/aws/scan`; RQ when `REDIS_URL` is set, inline in local development) and
  limited to one scan of each kind per tenant per `WATCHDOG_MIN_SCAN_HOURS` (default 6). `python -m app.jobs watchdog` scans every
  enabled tenant once, by hand; scheduled scans use the schedules below.

## Expected monthly cost (estimate)
Each cost scan also answers "what will my bill be with what is running now?" (Cloud page, Cost tab):
- **Estimate from current resources:** running EC2 servers (type x hourly price x 730 hours), all EBS disks (GB x price per GB-month, attached or not,
  so a stopped server still pays for its disks), Elastic IP addresses ($0.005 an hour each), RDS databases (class x engine x Single/Multi-AZ x 730 hours, plus
  storage; stopped databases pay storage only; Aurora storage is not modelled), load balancers (the fixed hourly charge by type) and NAT gateways (the fixed hourly
  charge), S3 buckets (Standard storage only, size from the CloudWatch storage metric, 1-3 days old) and Lambda functions (the last 30 days of calls and
  run time from CloudWatch, before the free allowance). On-demand list prices in US dollars; Oracle and SQL Server use the lowest licence variant, so they are approximate. Each kind is read on its own: one that
  cannot be read (for example a role that is not updated yet) is named as missing and the others still count.
  A resource whose price is not known is shown as "price not in our list yet" and is never counted as zero.
- **AWS's own figures beside it:** last complete month's bill and the forecast for this month (month so far + Cost Explorer's forecast for the rest),
  with one sentence on the gap. A forecast that cannot be read (role not updated, or an account too new) leaves the estimate in place and says why.
  Accounts billed in a currency other than US dollars get the estimate only.
- **Not included** (stated next to the number): data transfer, requests, snapshots, extra disk speed, support, taxes, credits, Savings Plans,
  Reserved Instances, Spot, and per-use charges (load balancer capacity units, NAT data processed, database backups) and services this estimate does not cover yet (queues, caches, container and data services...).
- **Prices:** `python -m app.jobs refresh-prices` (monthly, EventBridge `prices` in `infra/modules/scheduler`) reads the free AWS Pricing API for the
  regions customers use and stores the prices in `price_entries`; scans never call it. Until the first refresh a small bundled **US East** list
  (`app/watchdog/prices_seed.json`) is used, other regions show "price not in our list yet". A failed refresh keeps the previous prices. The
  worker needs `pricing:GetProducts` (public data, no customer access; `infra/modules/ecs`).
- **Existing customers** must update their role stack once to add `ce:GetCostForecast`, `ec2:DescribeNatGateways` and `elasticloadbalancing:DescribeLoadBalancers` and `lambda:ListFunctions` (new templates have them; `SecurityAudit` already allows the describes and list, so only the forecast is likely to be missing).
- **Azure:** the same tab shows one estimate per subscription: running virtual machines (size x hourly price x 730 hours; deallocated ones pay for disks only),
  managed disks by size band (P10, E20, S30...: one monthly price each, attached or not) and static or Standard public IP addresses, from the public Azure retail price
  list (no sign-in; `python -m app.jobs refresh-prices` reads it for a starter list of regions plus every region an earlier estimate found resources in). There is no bundled
  Azure list: until the first refresh the lines say "price not in our list yet". Last month's bill comes from Cost Management; a bill in a currency other than US dollars
  is not put beside the dollar estimate, and there is no Azure forecast yet. Spot, Reservations, Hybrid Benefit, traffic and other services are not included.
  **Not verified against the live Azure APIs** (field names follow Microsoft's documentation).
- Stored in `cost_snapshots` / `cost_lines` (last 12 per account); API `GET /security/cloud/cost`.
- **Not verified against real AWS:** the Pricing API response shapes and Cost Explorer/forecast answers are tested against fakes of the documented
  formats. After the first deploy, run `refresh-prices`, then compare a few numbers with the AWS Pricing Calculator and the Billing console.

## Azure (second cloud)
Azure is a second provider behind the same scan service: setup, roles, checks, limits and what is not verified are in
`docs/connect-azure.md`. In short: the customer's own Entra app with Reader, Security Reader and Cost Management Reader; our read-only
role check before every scan; Prowler for Azure for security and our own cost checks; findings keyed by provider and subscription so one
cloud's scan never resolves another's; savings never added across currencies.
- **Client secret hand-off (isolated runner):** the worker writes the secret as one object under `inputs/` in the hand-off bucket
  (private, versioned, KMS-encrypted by default, expires in a day) and tells the Fargate task only the object's name. The task reads it,
  deletes that exact version before it runs anything, and gives it only to the Prowler process; the worker deletes it again afterwards.
  The scanner role may read and delete only `inputs/*`. Terraform change in `infra/modules/ecs/main.tf`; applying it is the owner's job.
- A company with several clouds gets one scan record per cloud. A rejected or failed cloud never stops the others.

## Scan schedules
A company admin chooses when scans run (Cloud page, "Schedule"). Security checks and cost checks have separate schedules:
every day at one or more times (up to six), on chosen days of the week, once a month (a day number, the first
weekday, or the last day), or every N hours. Times are read in the company's own time zone (`tenants.timezone`, default
UTC until set); summer-time changes keep the chosen clock time. A skipped clock time runs right after the gap, a repeated
one runs once, and "day 31" runs on the last day of shorter months.
- **Tick:** `python -m app.jobs schedule-tick` runs every 5 minutes (EventBridge `rate(5 minutes)`, replacing the old fixed
  daily `watchdog` job). It queues one scan per company whose schedule is due, then moves to the next slot after now:
  after an outage there is one catch-up scan, not one per missed slot. A scan that is still running is retried for 30
  minutes, then recorded as skipped; two scans never run at once. A company with no confirmed role is skipped.
- **Limits:** scans of one kind must be at least `WATCHDOG_MIN_SCAN_HOURS` apart. Each schedule gets a fixed 0 to
  `WATCHDOG_SCHEDULE_JITTER_MINUTES` offset so companies do not all scan at once. AWS Cost Explorer costs about $0.01 per
  request and each cost scan makes one; the page shows the cost note and the rough number of scans per month.
- **Records:** each run is `ran`, `skipped` or `failed` with a reason code (`scan_schedule_runs`, kept 90 days); every change
  and run is also in the audit log. A security-only scan never marks cost findings resolved, and the reverse.
- **Existing companies:** migration 0024 gave every company with an AWS connection the old schedule (daily 03:00, security and
  cost, UTC), so nobody lost their daily scan. Applying the Terraform change is the owner's job.

## Findings and alerts
- A finding is a failing check on one resource, deduplicated per company; it moves new, acknowledged, resolved.
  It is resolved only when its check **ran** and now passes: a scanner that silently skipped a check cannot make
  problems look fixed. A failed security or cost part gives a partial scan (`reason` set) and changes nothing.
- Each finding is shown as a card: what, why it matters, how to fix (from `app/watchdog/catalogue.py`, advisory wording).
  Unknown checks get a generic card.
- New **high**-severity security findings raise one `security_alert` ticket per scan and notify the company admins
  (Slack/Teams message and dashboard). Nothing is fixed automatically.
- The "advisory score" is a simple count-based number (100 minus 15 per high, 5 per medium, 1 per low). It is a
  prioritisation aid only.

## What we store
| Data | Where | Notes |
|---|---|---|
| Account id, role ARN, regions, external id (encrypted), status, reason codes | `aws_connections` | deleted on disconnect |
| Scan status, counts, reason code | `watchdog_scans` | |
| Check id, resource id, region, severity, status, estimated saving | `watchdog_findings` | no resource contents, tags or raw output |
| Audit rows (`aws.*`, `watchdog.*`) | `audit_log` | append-only; reason codes only |

## Run it
Set `WATCHDOG_AWS_ACCOUNT_ID` (our account; inert without it) and make Prowler available (`PROWLER_BIN`, default
`prowler` on PATH). See `.env.example` for the tuning variables.

## Not verified / needs a human before launch
- **Prowler:** command-line flags (`--output-formats json-ocsf`, `--checks`, `--region`, ...), the output field names
  and **every check id in the catalogue were written from memory of its documentation and never run against a real
  Prowler.** A wrong check id may make Prowler abort. Run one real scan against a test account, compare the parser
  and the check list against the Prowler version you pin, and fix what differs. The parser accepts the OCSF and the
  older JSON shapes and skips records it does not understand.
- **Test data:** the tests use hand-built Prowler-shaped fixtures and botocore stubs, not recordings from a real account.
- **AWS side:** the boto3 calls (STS AssumeRole, IAM policy reads and simulation, EC2, CloudWatch, Cost Explorer) were
  tested against botocore's stubber and, for the role check (assume the role, read its policies, simulate), one real
  AWS account. The first real run showed that AWS's `SecurityAudit` policy contains actions a name-based rule rejects;
  it is now trusted by its exact ARN (see above). The scan itself has not been run against a real account.
- **Operations:** container-per-scan isolation, the schedule, and our own AWS identity and account are Phase 10.
