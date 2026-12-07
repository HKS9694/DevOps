# Connect an Azure subscription (Cloud Watchdog)

Readiness note: this is an advisory setup guide, not a guarantee of security or compliance. Azure support is new and has so
far only been tested against simulated Azure responses, never a real subscription (see "Not verified" below).

## What you give us, and what we can do with it
You create an **app registration in your own Microsoft Entra directory** and give it three read-only Azure roles on up to five
subscriptions. We keep the app's client secret **encrypted**, use it only to sign in as that app, and never show it again.

| Role | Used for |
|---|---|
| Reader | Listing resources and settings (security checks) |
| Security Reader | Microsoft Defender for Cloud settings (security checks) |
| Cost Management Reader | The monthly cost query (bill-jump check). Optional for security checks |

**Before every scan** we read the app's role assignments and refuse the connection unless every role it holds can only read:
the three above, or a custom role whose actions all end in `/read` and that has no data actions (blobs, secrets). A role such as
Contributor or Owner is rejected, a role we cannot read is rejected, and a subscription with no role is an error. Not checked:
Microsoft Entra directory roles of the app (they are not Azure roles), and Azure policy or deny assignments.

## Steps
1. Either apply `docs/azure-readonly-role.tf`, or run the Azure CLI commands shown on the Cloud page (Azure tab).
2. Open **Cloud > Azure**, enter the directory id, application id, the subscription ids and the client secret, and save.
3. Choose **Check access now**. Then **Scan now**, or set a schedule.

## What runs
- **Security checks:** Prowler for Azure, a curated list of 37 checks (storage, network security groups, Key Vault, SQL, Defender,
  logging, web apps, containers). Microsoft Entra checks are left out on purpose: they need directory permissions these roles do
  not give. With the isolated scanner configured, each scan runs in its own container; the client secret reaches it through one
  short-lived object in the private hand-off bucket, never through the task's environment (see `docs/cloud-watchdog.md`).
- **Cost checks (ours):** disks not attached to anything, static public IPs not in use, virtual machines Azure Advisor calls
  under-used, and month-over-month bill jumps per service. **No price table:** a saving is shown only where Azure Advisor gives
  one (its annual figure divided by 12), always with its currency. Amounts in different currencies are never added or compared.
  `WATCHDOG_BILL_JUMP_MIN_USD` is a plain number read in your billing currency (not converted).
- Findings, alerts, scores, schedules and the audit log work as for AWS. Disconnecting hides that cloud's findings.

## What we store
Directory, application and subscription ids, the encrypted client secret, status and reason codes (`cloud_connections`); per
finding the check id, resource id, location, subscription, severity and currency (`watchdog_findings`). No resource contents,
tags, invoices or raw scanner output. Audit rows (`azure.*`, `watchdog.*`) carry reason codes only, never the secret.

## Failure reason codes (never include secrets or response bodies)
`auth_failed`, `auth_timeout`, `auth_unreachable`, `timeout`, `unreachable`, `throttled`, `no_assignment`, `missing_reader`,
`too_many_assignments`, `allows:<action>`, `data_access`, `invalid_config:*`, `unreadable_config`, `azure_<status>[:<code>]`,
`invalid_response`, `runner_unavailable`, `runner_failed`, `invalid_output`.

## Not verified (needs a free Azure test subscription before anyone relies on it)
- Prowler for Azure: flags (`--sp-env-auth`, `--subscription-ids`, `--checks`, `--output-formats json-ocsf`), output field names
  and **every check id** were written from its documentation.
- Azure REST: role-assignment filter `assignedTo()` (and whether it includes inherited and group-based assignments), the
  built-in role ids, Resource/Compute/Network list shapes, Advisor fields (`annualSavingsAmount`, `savingsCurrency`) and the Cost
  Management query body and its column names.
- Whether Reader exposes anything sensitive in a particular subscription.
- Cost Management Reader granted at management-group or billing scope is not looked for.

## Expected monthly cost
The Cost tab also shows an estimate of the monthly cost of the virtual machines, managed disks and public IP addresses in each subscription, from public Azure
retail prices. It needs no extra role: Reader and Cost Management Reader already cover it. How it is worked out, what it leaves out and what is not verified:
`docs/cloud-watchdog.md`, section "Expected monthly cost".
