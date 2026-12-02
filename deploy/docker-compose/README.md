# One server with Docker Compose

The simplest way to run everything: one Linux server or VM (any provider) with Docker, or a laptop to try it. PostgreSQL,
Redis, the api, the dashboard, a worker and a scheduler all run as containers on one private network.

> **Not run yet.** `compose.yaml` passes `docker compose config` (checked, including the secret scoping: the dashboard never receives
> `ADMIN_TOKEN`, the api never receives `AUTH_SECRET`). The containers were not started because no container engine was available
> where this was written. Try it on a throwaway server first.

## What you need
- A Linux server with **Docker Engine 24+ and the Compose plugin** (`docker compose version` works), 2 vCPU and 4 GB RAM or more (the Prowler worker is the heaviest part), and 20 GB disk.
- A **domain name** pointing at the server (for HTTPS). Not needed to just look around on `localhost`.
- An **OpenID Connect identity provider** for signing in (Keycloak: [`docs/keycloak.md`](../../docs/keycloak.md)). Without one the dashboard cannot sign anyone in.
- Ports **80 and 443** open to the internet if you use the built-in HTTPS (Caddy). Nothing else should be open: the api, the database and Redis stay private.

## Steps
1. **Get the code on the server**
   ```
   git clone https://github.com/HKS9694/DevOps.git /opt/esyshapes && cd /opt/esyshapes/deploy/docker-compose
   ```
2. **Create your settings file**
   ```
   cp env.example .env && chmod 600 .env
   ../scripts/gen-secrets.sh        # prints values: paste them over the CHANGE_ME lines in .env
   ```
   Then fill in `APP_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_AUDIENCE` (and `OIDC_CLIENT_SECRET`), and `APP_HOST` / `BOTS_HOST` if you use HTTPS.
   Everything else can stay empty for a first look. See [`../CONFIG.md`](../CONFIG.md).
3. **Check the file** (prints names that are wrong, never values)
   ```
   ../scripts/preflight.sh .env
   ```
4. **Start it** (builds the images the first time; takes several minutes, the Prowler worker is large)
   ```
   docker compose up -d --build
   docker compose ps          # postgres, redis, api, web, worker, scheduler should be "running"; migrate "exited (0)"
   ```
   `migrate` runs `alembic upgrade head` first and the api only starts after it finishes with exit code 0. If the api does not start, read `docker compose logs migrate`.
5. **Check it is alive**
   ```
   curl -s http://127.0.0.1:8000/healthz     # {"ok":true}
   curl -s http://127.0.0.1:8000/readyz      # {"ok":true}  (the database answers)
   curl -sI http://127.0.0.1:3000/login      # HTTP 200
   ```
6. **HTTPS and your domain.** Make DNS for `APP_HOST` (and `BOTS_HOST` if you use bots) point at the server, set both in `.env`, then:
   ```
   docker compose --profile https up -d
   ```
   Caddy gets and renews certificates by itself. Set `APP_URL=https://<APP_HOST>` in `.env` and run `docker compose up -d` again so the dashboard picks it up.
   In your identity provider add the redirect URL `https://<APP_HOST>/auth/callback`. If you do not use Caddy, put your own HTTPS reverse proxy in front of port 3000 (the dashboard) and, for bots, ports 3000 (`/slack/*`) and 3978 (`/teams/*`).
7. **Create the first company** (the api answers on this machine only):
   ```
   source .env
   curl -s -X POST http://127.0.0.1:8000/admin/tenants -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
        -d '{"name":"Your Company","admin_email":"you@yourcompany.com","admin_name":"Your Name"}'
   curl -s -X PUT http://127.0.0.1:8000/admin/tenants/1/plan -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"plan":"pro"}'
   ```
   The first answer has an `api_key` shown once: save it in your password vault. The admin email must exist in your identity provider with the email marked verified.
8. **Sign in** at `APP_URL` as that admin.
9. **Chat bots (optional).** Set `SLACK_SIGNING_SECRET`, then `docker compose --profile slack up -d` (and/or `--profile teams`). Continue with [`docs/slack-setup.md`](../../docs/slack-setup.md) or [`docs/teams-setup.md`](../../docs/teams-setup.md); the request URLs are `https://<BOTS_HOST>/slack/events` and `https://<BOTS_HOST>/teams/<bot_key>/messages`.
10. **Daily jobs.** Install the lines you need from [`cron.example`](cron.example) (`crontab -e`). Scheduled scans are already started every 5 minutes by the `scheduler` service.
11. **Backups.** Daily: `docker compose exec -T postgres pg_dump -U helpdesk helpdesk | gzip > /backups/helpdesk-$(date +%F).sql.gz`, copied off the server. Keep `ENCRYPTION_KEY` in your password vault. Test a restore once.

## Day to day
| Task | Command |
|---|---|
| Logs | `docker compose logs -f api` (or `web`, `worker`, `scheduler`) |
| Update to a new version | `git pull && docker compose up -d --build` (migrations run first, automatically) |
| Roll back | `git checkout <previous tag>` then `docker compose up -d --build` |
| Stop everything | `docker compose down` (keeps the database volume); `down -v` **deletes the database** |
| Run a job by hand | `docker compose --profile jobs run --rm job leaks` |
| Open a database shell | `docker compose exec postgres psql -U helpdesk helpdesk` |

## Using your own database or registry
- **External PostgreSQL:** remove the `postgres` service and its `depends_on` lines, set `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` and `DB_SSLMODE=require` in the `x-backend-env` block.
- **Images from a registry:** build and push with `REGISTRY=... TAG=... PUSH=1 ../scripts/build-images.sh`, set `REGISTRY` and `TAG` in `.env`, and use `docker compose pull` instead of `--build`.

## Limits of this setup
One server is one point of failure and the database lives on its disk (back it up). No autoscaling. Redis has no password but is only reachable on the compose network. The Prowler worker runs on the same machine as everything else. For several servers or high availability, use the Kubernetes or AWS guides.
