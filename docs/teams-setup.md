# Microsoft Teams bot: setup, security model and limits

Readiness note: this is advisory setup guidance, not a security or compliance guarantee. See
"Not verified" before relying on it: nothing here could be tested against real Teams or Azure.

## How it fits together
```
Teams user <-> Teams <-> Bot Framework service --HTTPS--> bots/teams (POST /teams/<bot_key>/messages)
                                                              |  checks, then shared rules (bots/core)
                                                              v
                                                   backend /bot/teams/*  (tenant from bot_key)
backend notification outbox --poll--> bots/teams --Bot Connector--> Teams (approvals, status updates)
```
- One bot registration **per customer** (their own Azure Bot + Entra app, in their directory). Its
  app secret is stored Fernet-encrypted; the messaging URL contains an opaque `bot_key` that selects
  the customer, so we never choose credentials by parsing an untrusted token.
- A tenant uses one chat platform (Slack **or** Teams), enforced by the backend in both directions.
- All behaviour (tickets, approvals, status messages, redaction) lives in `bots/core` and is shared
  with the Slack bot; `bots/teams` only does Teams transport, cards and identity.
- Why no Microsoft SDK: `docs/adr/0001-teams-transport.md`.

## Set up one customer
1. In the customer's Azure/Entra: create an **Azure Bot** (single-tenant) with an Entra app
   registration and a client secret.
2. Register it with us (admin token required; the secret is encrypted before storage and never
   returned or logged):
   ```
   PUT /admin/tenants/{tenant_id}/teams
   {"aad_tenant_id": "<customer directory GUID>", "app_id": "<bot app GUID>", "app_secret": "<secret>"}
   ```
   The response gives `messaging_path` (`/teams/<bot_key>/messages`). PUT again to rotate the secret
   (the URL stays the same); `DELETE /admin/tenants/{id}/teams` removes the bot and its stored chats.
3. In the Azure Bot, set the **messaging endpoint** to `https://<bot host><messaging_path>` and enable
   the **Microsoft Teams** channel.
4. Build and upload the app package (placeholder icons: replace them):
   ```
   cd bots/teams && python make_manifest.py --app-id <bot app GUID> --developer "<company>" \
     --website https://... --privacy https://... --terms https://... --out helpdesk-teams.zip
   ```
   The bot works in **personal (1:1) chats only**; group chats and channels are refused.
5. **Pre-install the app for managers/approvers** (Teams admin setup policy), or ask them to open the
   bot once. Teams only lets a bot message someone first if it has a stored conversation with them. An
   approver we have never heard from cannot be messaged: the notification is retried, then marked
   failed (and audited), and the requester's ticket is unaffected. The dashboard shows pending
   approvals either way.
6. Run: `cd bots/teams && python -m it_teams_bot.main` (port `PORT`, default 3978; one instance, since
   it also runs the notification poller).

Configuration (bot service): `BACKEND_URL`, `BOT_SERVICE_TOKEN`, `ENCRYPTION_KEY` (same as the
backend), `PORT`, `TEAMS_SERVICE_URL_HOSTS` (optional extra service hosts; set the same on the backend).

## What is checked on every inbound message (in this order; nothing is acted on until all pass)
1. Body size and JSON shape. 2. The `bot_key` is a registered customer bot. 3. The bearer token is a
valid Bot Framework token: RS256 only (never read from the token), signed by a key from Microsoft's
published key set, issuer `https://api.botframework.com`, audience = **this** bot's app id, not expired
(5 minutes' leeway), and its `serviceurl` claim equals the activity's `serviceUrl` (a token for one
service cannot be replayed against another). 4. The chat's Entra tenant (`channelData.tenant.id`) is
the customer's own directory. 5. `serviceUrl` is an allowed Teams host (https, no credentials, no
ports/queries, plain paths). 6. The activity id was not already handled (Teams retries on timeouts).

Identity: who is talking comes from the verified activity's sender plus Teams' **roster** (the member's
email/UPN); message text is never used to decide who someone is. Unknown users get a friendly reply, no
ticket, and an audit row. Approval buttons carry only an action id and a decision; the **backend**
decides whether the clicker is the named approver (never the requester). A button payload is
client-supplied, so anything but exactly our shape is ignored; the short context line shown after a
decision is escaped and never used for any decision.

Outbound: the app secret never leaves the bot's memory except to Microsoft's token endpoint; tokens are
cached per customer and refreshed on expiry or a 401; calls go only to allowed `serviceUrl` hosts
(validated before a token is even fetched, and again before a stored conversation is saved or used);
ids placed in URL paths are validated and percent-encoded; errors carry short reason codes, never
bodies, tokens or message text. Ticket text is stripped of obvious secrets before it leaves the bot and
again by the backend.

## Not verified (read before the first customer)
- **Real Teams and Azure Bot.** Everything is tested against fakes of Microsoft's endpoints. Message
  delivery, Adaptive Card rendering, button behaviour and the app package must be tried in a real tenant.
- **Bot registration rules.** I believe Microsoft restricts creating new multi-tenant bots, which is why
  the design is one single-tenant bot per customer. Check Microsoft's current policy.
- **Markdown escaping.** We escape only what changes meaning in Teams' Markdown subset
  (`\ ` * _ [ ] < >` and a leading list/heading marker). How Teams renders those escapes was not tested.
  Long bare URLs or emails typed into a name may still be auto-linked by Teams.
- **Roster email.** Teams may omit `email` for some accounts (guests, some tenants); we fall back to the
  UPN. If the UPN differs from the address in the helpdesk, the user is "not registered".
- **Service hosts and cloud.** Only the public cloud's token endpoint and scope are built in. The
  allowlist covers the public, GCC and GCC High service hosts as I know them; verify, and extend with
  `TEAMS_SERVICE_URL_HOSTS` if needed.
- **Scale.** Activity de-duplication and the notification poller are per process: run a single bot
  instance (two pollers could deliver the same approval twice before it is acknowledged).
- **No rate limiting** on the endpoint beyond the token check; put it behind your edge/WAF.
