# Slack bot setup

How it fits together: employees talk to the Slack app; the bot (`bots/slack`) calls the backend `/bot/*`
API with `BOT_SERVICE_TOKEN`. The backend maps the Slack workspace (`team_id`) to a tenant, and the
bot token is stored **encrypted** (Fernet key `SLACK_TOKEN_ENCRYPTION_KEY`). Status and approval
messages come from the backend's notification outbox, which the bot polls every few seconds.

> A tenant uses one chat platform: registering a Slack workspace is refused if the tenant already
> uses Teams (and the other way round). Shared bot behaviour lives in `bots/core`.

## 1. Create the Slack app (from manifest)
```yaml
display_information:
  name: EsyIT Manage
features:
  bot_user: {display_name: EsyIT Manage, always_online: true}
  app_home: {messages_tab_enabled: true, messages_tab_read_only_enabled: false}
  slash_commands:
    - command: /it
      url: https://YOUR-BOT-HOST/slack/events
      description: Ask IT for help
      usage_hint: I can't print
oauth_config:
  scopes:
    bot: [chat:write, im:write, im:history, users:read, users:read.email, commands]
settings:
  event_subscriptions:
    request_url: https://YOUR-BOT-HOST/slack/events
    bot_events: [message.im]
  interactivity: {is_enabled: true, request_url: https://YOUR-BOT-HOST/slack/events}
  socket_mode_enabled: false   # true only for local dev
```
Scopes are the minimum for: reading the user's own email (identity), DMing people, receiving DMs and `/it`.

## 2. Configure and run
1. Backend: set `ADMIN_TOKEN`, `BOT_SERVICE_TOKEN`, `ENCRYPTION_KEY` (or the legacy `SLACK_TOKEN_ENCRYPTION_KEY`); run `alembic upgrade head`.
2. Create a tenant and its users (`POST /admin/tenants`, `POST /users` with the tenant API key). Every
   employee's Slack email must match their user email; set `manager_email` so approvals have an approver.
3. Install the app to the workspace and copy the Bot User OAuth Token (`xoxb-...`) and the signing secret.
4. Register the workspace (token is encrypted before storage):
   `POST /admin/slack-workspaces` with header `X-Admin-Token` and `{"tenant_id", "team_id", "bot_token"}`.
5. Bot: set `BACKEND_URL`, `BOT_SERVICE_TOKEN`, `SLACK_SIGNING_SECRET` and the same encryption key as the backend,
   and run `python -m it_slack_bot.main` from `bots/slack`.
   Local dev: also set `SLACK_APP_TOKEN` (Socket Mode; no public URL).

## Security notes
- Production uses HTTP mode; Bolt verifies every request signature (5-minute window). Socket Mode is
  authenticated by Slack's WebSocket and is for development only.
- Identity comes from Slack (`users.info` on the verified user ID), never from message text.
  Approval buttons carry only the action id; the backend enforces the named approver and blocks self-approval.
- `BOT_SERVICE_TOKEN` is powerful: whoever holds it can act as any user in any mapped workspace.
  Keep it in a secrets manager and rotate on suspicion (covered in the Phase 11 threat model).
- Ticket text is scrubbed of obvious secrets before it leaves the bot; users are still told never to
  share passwords in chat.
- Notifications for tenants without a Slack workspace are not exposed to the bot.
