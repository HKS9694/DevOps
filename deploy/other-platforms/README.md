# Any other platform (Azure, Google Cloud, PaaS, plain VM)

The platform is a set of ordinary containers, so it runs anywhere that runs containers. This page gives the **exact list of
things any platform must provide**, then short notes per platform.

> **Written from general knowledge of these platforms and not tested on any of them.** The container commands, ports, health
> paths and settings below are taken from this repository's Dockerfiles and code and are exact. Anything platform-specific
> (menu names, flags, product limits) can have changed: confirm it in that platform's documentation before relying on it.

## What every platform must provide
| Need | Detail |
|---|---|
| **3 images** | `esyshapes-api`, `esyshapes-worker` (api + Prowler), `esyshapes-web`, built by [`../scripts/build-images.sh`](../scripts/build-images.sh) and pushed to a registry the platform can pull from |
| **PostgreSQL 16** | A managed database is best. TLS on (`DB_SSLMODE=require`) unless it is on a private network. Settings `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` |
| **Redis** | For the job queue (`REDIS_URL`). A small managed Redis is fine. Needed for the worker, scans from the dashboard and schedules |
| **Owner console (optional)** | `OWNER_EMAILS` (your email) on the api, worker and jobs; `OWNER_CONSOLE_PATH` (16-64 lowercase letters and digits, private) on the web container; the role `platform-owner` for yourself in the identity provider. Both empty = the console is off ([`docs/owner-console.md`](../../docs/owner-console.md)) |
| **Secrets** | `ADMIN_TOKEN`, `ENCRYPTION_KEY`, `BOT_SERVICE_TOKEN` (legacy, any random 32+ characters), `AUTH_SECRET`, the database password, `OIDC_CLIENT_SECRET`... in the platform's secret store, injected as environment variables |
| **HTTPS and a domain** for the dashboard | Usually provided by the platform. `APP_URL` must be that `https://` address |
| **A private network path** from the dashboard to the api | The api must **not** have a public address |
| **A way to run a command once** | For the migration before each release, and for the first-company `curl` |
| **A way to run commands on a timer** | Every 5 minutes `python -m app.jobs schedule-tick`; daily `leaks`, `keys`, `backups`, `purge`, `security-daily`, and monthly `refresh-prices` (all with the api image; times in [`../docker-compose/cron.example`](../docker-compose/cron.example)) |
| **Enough memory for the worker** | 2 GB limit; Prowler is the heavy part |

### The containers and their commands
| Container | Image | Command (default unless shown) | Port | Health | Reachable from |
|---|---|---|---|---|---|
| migrate (once per release) | api | `alembic upgrade head` | | exit code 0 | |
| api | api | `uvicorn app.main:app --host 0.0.0.0 --port 8000` | 8000 | `GET /healthz`, `GET /readyz` | dashboard only |
| web | web | `npx next start -p 3000` | 3000 | `GET /login` | the internet (HTTPS) |
| worker | worker | `python -m app.worker` | | | |
| timers | api | `python -m app.jobs <name>` | | exit code | |

Which settings each container needs: [`../CONFIG.md`](../CONFIG.md). The dashboard needs all five of `BACKEND_URL`, `APP_URL`, `AUTH_SECRET`, `OIDC_ISSUER`, `OIDC_CLIENT_ID` or every page returns an error (checked).

### The order, every time
1. Create the database and secrets. 2. Run **migrate** and wait for exit code 0. 3. Start/roll **api**. 4. Start/roll **web** and **worker**. 5. Set up the owner and create the first company ([`../README.md`](../README.md), steps 7 to 15) and sign in.

---

## A plain VM (Hetzner, DigitalOcean, Linode, EC2, an office server...)
Use [`../docker-compose/`](../docker-compose/README.md). It is the same thing with one command.

## Azure Container Apps
1. Create a **resource group**, a **Container Apps environment** (with a virtual network if the database is private), and a **container registry**; push the images.
2. Create **Azure Database for PostgreSQL** (flexible server) and **Azure Cache for Redis**; set `DB_SSLMODE=require` and `REDIS_URL` (`rediss://:key@host:6380/0` for TLS).
3. Put the secrets in the Container Apps secret store (or Key Vault) and reference them as environment variables.
4. Create the apps: **api** with **internal ingress only** (target port 8000), **web** with **external ingress** (target port 3000; the platform gives HTTPS and a certificate, or add your custom domain), **worker** with no ingress, 1 replica, 1 vCPU / 2 GB. Set `BACKEND_URL` for the web app to the api's internal address.
5. Run **migrate** as a Container Apps **job** (manual trigger) with the command `alembic upgrade head` before each release. Create **scheduled jobs** (cron expression) for `schedule-tick` (`*/5 * * * *`) and the daily ones.

## Google Cloud Run
1. Push the images to **Artifact Registry**; create **Cloud SQL for PostgreSQL** and **Memorystore for Redis** (Cloud Run needs a **VPC connector** or Direct VPC egress to reach Redis).
2. Secrets in **Secret Manager**, mounted as environment variables.
3. Deploy **api** as a Cloud Run **service** with ingress set to **internal** and "require authentication" off only because it is private; deploy **web** as a service with public access (you get HTTPS) and `BACKEND_URL` pointing at the api's internal URL. Cloud Run services scale to zero unless you set a minimum: set **min instances 1** for the api and web.
4. **worker** does not receive requests, so run it as a Cloud Run **worker pool** or **service with CPU always allocated and 1 minimum instance** (an always-on process): Cloud Run's default request-driven CPU would starve it. Check what your region and plan offer.
5. **migrate** and the timers are Cloud Run **jobs**; trigger the timers with **Cloud Scheduler**.
6. For Cloud SQL use a **private IP** as `DB_HOST` (the simplest). Connecting through the Cloud SQL connector or a `/cloudsql/...` socket path was not tried with the `DB_*` settings (they add `sslmode`, which does not apply to sockets): if you need that, put the whole connection string in `DATABASE_URL` and test it.

## PaaS (Render, Railway, Fly.io, DigitalOcean App Platform, Heroku-style)
1. Create a managed **PostgreSQL 16** and **Redis**. Add the secrets in the platform's environment settings.
2. Create **web** (public, port 3000) and **api** as a **private service / internal network** app (port 8000). If the platform cannot make a service private, put the api behind the platform's private networking or do not use that platform: the api must not be public.
3. Add a **worker** (background worker type), a **pre-deploy or release command** `alembic upgrade head` for the api, and **cron jobs** for `schedule-tick` and the daily jobs. If the platform's minimum cron interval is above 5 minutes, scheduled scans will start late by that much.
4. Point `BACKEND_URL` at the api's private address and `APP_URL` at the public one.

## Managed Kubernetes on any cloud
Use [`../kubernetes/`](../kubernetes/README.md); it has per-cloud notes.

---

## Scheduled jobs with systemd (plain VM)
One unit plus one timer per job; the unit runs the api image once and exits. Example for the 5-minute tick (`/etc/systemd/system/esy-tick.service` and `.timer`):
```
[Service]
Type=oneshot
ExecStart=/usr/bin/docker run --rm --env-file /etc/esyshapes/env esyshapes-api python -m app.jobs schedule-tick
[Timer]
OnCalendar=*:0/5
Persistent=true
[Install]
WantedBy=timers.target
```
(put `[Timer]` in the `.timer` file, `[Service]` in the `.service` file). Same pattern for `leaks` (`*-*-* 02:30`), `keys` (`03:30`), `backups` (`03:45`), `purge` (`04:00`), `security-daily` (`05:30`) and `refresh-prices` (`*-*-01 03:00`). Enable with `systemctl enable --now esy-tick.timer`. These examples were not run here.

## Check list before you call it done (any platform)
- [ ] `https://<APP_URL>/login` loads and signing in works end to end.
- [ ] The api has **no public address** (try it from outside: it must not answer).
- [ ] `GET /readyz` on the api returns `{"ok":true}`.
- [ ] The migration finished with exit code 0 and runs again before each release.
- [ ] `ENCRYPTION_KEY` and the database are backed up, and a restore was tested once.
- [ ] A scan started from the Cloud page finishes (needs the worker and Redis) and the 5-minute schedule check runs.
- [ ] Alarms: api `/readyz` failing, worker not running, database storage, certificate expiry.
- [ ] No secret is in the image, the repository or a chat.
