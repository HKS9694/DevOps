# Verify your email domain

Before we check anything about a domain (for example for leaked passwords), you prove you own it. This takes about five minutes plus however long your DNS provider takes to publish a change.
Nothing is ever scanned for a domain that is not verified.

## Steps
1. In the dashboard open **Security** and, under **Company domains**, type your domain (for example `example.com`) and choose **Add domain**.
   Public company domains only: free mail providers (gmail.com, outlook.com and similar), internal names and IP addresses are refused.
2. The page shows a DNS record to add:
   - **Type:** TXT
   - **Name:** `_it-helpdesk-verify.example.com`
   - **Value:** `it-helpdesk-verify=<a long random token>`
3. Add that record at your DNS provider (where you manage the domain). Copy the value exactly; keep the quotes your provider adds, but no extra spaces.
4. Wait a few minutes (sometimes longer), then choose **Check now**. If the record is not visible yet you will be told; try again later (checks are limited to one every 30 seconds).
5. When it says **Verified**, staff addresses on that domain are included in the daily check.

## Good to know
- **The record expires if you do not use it:** the token is valid for **7 days** from when it was created. After that **Check now** is replaced by **Get a new record**: create a new one, publish it, and check again. The old record then no longer matches.
- **We re-check every day.** If the record disappears (for example the domain changed hands, or someone removed it), the domain goes back to **Not verified** and checks stop. Keep the record in place. A short DNS outage on our side does not un-verify a domain.
- **A domain can be verified by one company at a time.** If another company already verified it, you will be told "not available".
- **The token is not a secret.** It is published in public DNS by design; it only proves ownership and unlocks nothing else.
- You can **Remove** a domain at any time; it is no longer checked.

## If it does not work
| What you see | What to do |
|---|---|
| "We could not find the DNS record yet" | Wait for DNS to update, confirm the name is exactly `_it-helpdesk-verify.<your domain>` (some providers add the domain automatically, so you may only need to enter `_it-helpdesk-verify`) and that the value matches. |
| "The verification record has expired" | Choose **Get a new record** and publish the new value. |
| "That domain is already verified by another company" | Ask your IT provider; we cannot tell you which company. |
| "DNS could not be reached" | Try again later. |
