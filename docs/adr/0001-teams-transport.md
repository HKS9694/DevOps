# ADR 0001: Teams transport without an SDK

Status: accepted (Phase 6). Date: 2026-11-30.

## Context
Phase 6 adds a Microsoft Teams bot. Candidates on PyPI:
- classic Bot Framework SDK (`botbuilder-*` 4.17.1): I believe Microsoft has ended support for it; not verified.
- Microsoft 365 Agents SDK (`microsoft-agents-*` 1.9.0).
- Microsoft Teams SDK (`microsoft-teams-apps` 2.2.1): the first-party Teams library.

We need: many customers each with their own bot credentials (stored encrypted, like the M365 and
Google configs); every external call behind an interface with an offline fake (CLAUDE.md); one
transport shape shared with the Slack bot.

## Spike findings (Teams SDK 2.2.1, read, not adopted)
- One `App` per bot identity (`client_id`/`client_secret`/`tenant_id`), owning its own FastAPI
  server, MSAL token acquisition and a `PyJWKClient` that fetches keys over the network at
  validation time. Hosting one `App` per customer inside one process, and faking its network calls,
  would mean patching SDK internals.
- Its token validation matches the Bot Framework rules, which we reproduce ourselves:
  RS256 only; issuer `https://api.botframework.com`; audience one of `app_id`, `api://app_id`,
  `api://botid-app_id`; keys from `https://login.botframework.com/v1/.well-known/keys`; 300 s clock
  leeway; the token's `serviceurl` claim must equal the activity's `serviceUrl`.
- Outbound: OAuth client-credentials, scope `https://api.botframework.com/.default`; REST under
  `{serviceUrl}/v3/conversations/{id}/activities[/{activityId}]` (send, update) and
  `.../members/{id}` (roster lookup, which carries the member's email/UPN).

## Decision
Implement the small part of the Bot Framework REST protocol we need ourselves (`bots/teams`):
inbound token verification, an outbound connector client, and Adaptive Card rendering, each behind
an interface with a fake. Share all bot behaviour through `bots/core`. No new third-party Microsoft
dependency; the protocol facts above are the contract, and tests pin them.

## Consequences
- We own protocol correctness. Mitigation: strict verification tests (signature, issuer, audience,
  expiry, serviceUrl, algorithm confusion) and an allowlist on `serviceUrl` before any outbound call.
- If Microsoft changes the protocol or retires endpoints we must follow it ourselves; revisit this
  ADR if the Teams SDK later supports per-tenant credentials and injectable HTTP.
- Unverified here: real Teams clients and Azure Bot registration (no access from this environment).
