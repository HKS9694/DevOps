# Cloud update (parked discussion, not approved to build)

Status: **discussion notes only.** Nothing here is built. Each phase needs its own short plan and approval (CLAUDE.md).
Prices and AWS/Groq behaviour below are from memory or third-party pages and must be verified before they go into customer-facing text.

## A. Small fixes first
1. `docs/cloud-watchdog.md`: replace "ticket + Slack/Teams message" with alert destinations.
2. Azure security check cards (only 4 cost cards exist; the rest show the generic card).
3. Cost scan default weekly (migration 0024 gave older companies daily); weekly cost report with a per-day breakdown and week-on-week comparison (one Cost Explorer request).

## B. Log and event monitoring ("Level 0")
4. Read a fixed list of 8 to 10 CloudTrail events: push through an EventBridge rule in the customer account (primary) plus an hourly `LookupEvents` poll (safety net).
5. Checkpoint per account and source, de-duplicate by `eventID`, advance the checkpoint only after the batch is saved, fill gaps after an outage.
6. No silent gaps: heartbeat, finding when the customer's rule is deleted or disabled, canary event, unmonitored-region finding, alarms on our own failures, gaps shown on the dashboard.
7. Customer stack for the EventBridge rule (global events only in us-east-1) and a role-template update.
8. Source-IP rules: login from a new country, two countries within minutes, many failed logins.
9. GuardDuty findings ingest (Level 1), only when the customer already runs GuardDuty.
10. No raw logs stored: event name, time, actor type, severity, reason code only (rule 3).
Level 2 (VPC Flow Logs, CloudWatch Logs) is an opt-in add-on with a monthly cap; the customer pays the AWS cost.

## C. Rules and AI (after B)
11. Deterministic rule engine with a fixed schema, dry run on past events, audit, per-plan limits.
12. 10 to 15 starter rule templates.
13. Groq (opt-in, off by default): plain text to rule (only the rule text is sent), alert summary from counts. Zero Data Retention on, strict-schema model, our own schema validation, provider behind an interface with a fake for tests.
14. Advanced (opt-in): redacted, pre-filtered events read by the model.
Detection itself stays rules, GuardDuty and statistics; AI explains and prioritises.

## D. Pricing and plans (not final)
15. Bundle about $90 to $100 per month, 3 cloud accounts included, $10 per extra account, cap or Plus tier for large estates. One AWS account or one Azure subscription counts as one.
16. Per-plan account limit, confirmation warning on the 4th account, extra-account count in the owner console.
17. Customer wording on our API cost: "usually under $1 per month, a few dollars for large accounts" plus an API cost ledger. Measure first.
18. Sales wording: "most alerts arrive within 1 to 10 minutes", never "real-time" (rule 9).

## E. Verify before building
19. Real AWS sandbox: a week of scans, compare the bill, time a test alert end to end.
20. Read Groq's data, structured-output and pricing pages, the services agreement and the DPA; prototype with a real key.
21. Check AWS prices (Cost Explorer, CloudWatch, GuardDuty, EventBridge, Kinesis).

## F. Separate clean-ups
22. Remove `BOT_SERVICE_TOKEN`. 23. Drop the unused helpdesk tables (destructive, own decision). 24. Merge the Esy-IT PR. 25. Cluster release.

Suggested order: A, then 19, then B, D, C.
