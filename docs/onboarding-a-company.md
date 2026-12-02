# Onboarding a company (owner's playbook)

You are the platform owner. This is the order of work from a first enquiry to a customer who is up and running. What exists today is marked;
what does not exist yet is marked **not built yet**, so nothing here promises more than the product does.

## 1. Before the first customer (once)
Platform deployed ([`deploy/README.md`](../deploy/README.md)), owner role and console set up ([`owner-console.md`](owner-console.md)), your email and
the role in place, MFA on your account, backups tested.

## 2. A company contacts you
Enquiries from the website arrive in the console under **Enquiries** (and by email if SMTP is set). Talk to them first: what they use (Slack or Teams,
Microsoft 365 or Google Workspace, which clouds), and which products they want.

## 3. Create the company (you, in the console)
**Onboard a company**: name, the administrator's work email and name, plan. From an enquiry, **Create company from this** fills the form.
No password or API key is created or shown. If the console is off, use `deploy/scripts/onboard-company.sh` (it also discards the key).

## 4. Get the administrator able to sign in
Their email must exist in your identity provider with the email marked verified. For one customer that is a user in your Keycloak. For several
customers who use their own Microsoft or Google sign-in, set up Keycloak identity brokering (an operations step, see [`keycloak.md`](keycloak.md)).
Send them the dashboard address. First sign-in links their account by that verified email.

## 5. What the administrator does in their own dashboard
- Today: sign in and see their company; add their people through the API today, with the Users page **not built yet**; connect cloud accounts on the
  Cloud page ([`connect-aws.md`](connect-aws.md), [`connect-azure.md`](connect-azure.md)).
- Slack, Teams, Microsoft 365 and Google Workspace connections are still set up by you with the admin calls: the company's own **Connections** page is **not built yet**.
  Until then ask for those secrets through your normal secure channel, never in a ticket or chat, and never keep a copy.

## 6. Turn on the products (you)
Set the plan on the company's page (`free`, `starter`, `pro`, `msp`); use the pilot switches for Leaked passwords, Cloud Watchdog or Readiness on
top of the plan. Cloud scans, leaked-password alerts and the rest follow.

## 7. First scan and check
The administrator starts a scan from the Cloud page (or sets a schedule). In the console, the company page shows the connection status, the last scan
and its reason code if it failed, so you can help without seeing their findings.

## 8. If something goes wrong
Reason codes on the company page tell you where to look. To stop a company (unpaid, abuse, a lost credential) use **Suspend**: it needs a reason and the
company name typed, nothing is deleted, and **Resume** restores it. Every change you make is in the console's **Audit** page.

## What you never see
Ticket text, finding resources, employees' emails, scan data, secrets. If support needs more, ask the company's administrator; consent-based support
access is **not built yet**.
