# Kubernetes

Plain Kubernetes manifests (applied with `kubectl apply -k`, no Helm) for any cluster: EKS, AKS, GKE, k3s, on-premises.

> **Not applied to a cluster.** There was no cluster or `kubectl` where these were written. What was checked: every manifest is valid
> against the **Kubernetes 1.31 API schema** (strict, with `kubernetes-validate`: it also rejected a deliberately misspelt field and a
> wrong type), and tests verify the structure (selectors match, every referenced secret key exists, no secret values are committed, the
> dashboard never receives `ADMIN_TOKEN`, every pod is non-root with limits). What was **not** checked: that the pods actually start, the
> NetworkPolicy behaviour, the ingress, and read-only filesystem behaviour. Expect to fix small things on the first apply, in a test cluster, before real data.

## What you need first
- A cluster (Kubernetes **1.27+**) and `kubectl` pointing at it.
- An **ingress controller** (the manifests assume `ingress-nginx`; see the notes at the end for others) and a way to get **TLS certificates** (cert-manager, or your own secret).
- A **container registry** the cluster can pull from, and the five images pushed to it (`../scripts/build-images.sh`).
- **PostgreSQL 16** and **Redis**: managed services are best (RDS, Cloud SQL, Azure Database, ElastiCache, Memorystore...). For a try-out only, `optional/dev-datastores.yaml` runs throw-away copies inside the cluster.
- A domain name for the dashboard, and an **OpenID Connect identity provider** ([`docs/keycloak.md`](../../docs/keycloak.md)).

## What gets created
| Object | Name | Notes |
|---|---|---|
| Namespace | `esyshapes` | Pod Security "restricted": non-root, no extra privileges |
| ConfigMap | `esyshapes-config` | everything that is not secret |
| Secret | `esyshapes-secrets` | **you create it**, not in the kustomization |
| Job | `esyshapes-migrate` | `alembic upgrade head`, once per release |
| Deployment + Service | `esyshapes-api` | 2 replicas, **ClusterIP only**; waits for the migration before starting |
| Deployment | `esyshapes-worker` | background scans; image with Prowler |
| Deployment + Service | `esyshapes-web` | 2 replicas; the only thing the Ingress exposes |
| CronJobs | `esyshapes-job-*` | schedule check every 5 minutes, and the daily jobs |
| Ingress | `esyshapes-web` | HTTPS for the dashboard |
| NetworkPolicies | | default deny; api only from the dashboard and the worker/jobs |
| Optional | `optional/` | throw-away Postgres and Redis |

## Steps
1. **Build and push the images**, then put their names in `kustomization.yaml` (`images:`):
   ```
   REGISTRY=registry.example.com/myteam TAG=2026-12-02 PUSH=1 ../scripts/build-images.sh
   ```
2. **Create the namespace**
   ```
   kubectl apply -f namespace.yaml
   ```
3. **Create the secret** (never commit it). Generate the values, add the ones that come from other services, and load them:
   ```
   ../scripts/gen-secrets.sh | sed 's/^POSTGRES_PASSWORD=/DB_PASSWORD=/' | grep -E '^[A-Z_]+=' > /tmp/esyshapes.env
   # edit /tmp/esyshapes.env: set DB_PASSWORD to your database user's password; add OIDC_CLIENT_SECRET=...
   kubectl -n esyshapes create secret generic esyshapes-secrets --from-env-file=/tmp/esyshapes.env
   shred -u /tmp/esyshapes.env
   ```
   The required keys are `DB_PASSWORD`, `ADMIN_TOKEN`, `ENCRYPTION_KEY`, `BOT_SERVICE_TOKEN`, `AUTH_SECRET`. Back up `ENCRYPTION_KEY` in your password vault. The other keys in [`secret.example.yaml`](secret.example.yaml) are optional.
4. **Edit your settings:** `configmap.yaml` (database host, `APP_URL`, `OIDC_ISSUER`; everything marked `CHANGE_ME`) and `ingress.yaml` (your host name).
   For a try-out with the throw-away database also run `kubectl apply -f optional/dev-datastores.yaml` and set `DB_HOST: esyshapes-postgres`, `DB_SSLMODE: disable`.
5. **Review what will be applied**, then apply
   ```
   kubectl kustomize . | less
   kubectl apply -k .
   ```
6. **Wait for the migration, then for the pods**
   ```
   kubectl -n esyshapes wait --for=condition=complete job/esyshapes-migrate --timeout=600s
   kubectl -n esyshapes rollout status deploy/esyshapes-api deploy/esyshapes-web deploy/esyshapes-worker
   kubectl -n esyshapes get pods
   ```
   The api and worker pods stay in `Init:0/1` ("waiting for migrations") until the database is at the newest version. If they stay there, read `kubectl -n esyshapes logs job/esyshapes-migrate`.
7. **Point DNS at the ingress** (`kubectl -n esyshapes get ingress`), wait for the certificate, and in your identity provider add the redirect URL `https://<your host>/auth/callback`.
8. **Set up the owner and create the first company.** In `configmap.yaml` set `OWNER_EMAILS` (your email) and `OWNER_CONSOLE_PATH` (a value from `../scripts/gen-secrets.sh`; keep it private), run `kubectl apply -k .` and `kubectl -n esyshapes rollout restart deploy/esyshapes-api deploy/esyshapes-web`. Create the role `platform-owner` for yourself in your identity provider, with MFA ([`docs/keycloak.md`](../../docs/keycloak.md)). Open `https://<your host>/<OWNER_CONSOLE_PATH>` and choose **Onboard a company** ([`docs/owner-console.md`](../../docs/owner-console.md)). If you do not use the console, the command-line fallback follows. The api is not exposed, so reach it through a temporary tunnel from your own machine:
   ```
   kubectl -n esyshapes port-forward svc/esyshapes-api 8000:8000 &
   ADMIN_TOKEN="$(kubectl -n esyshapes get secret esyshapes-secrets -o jsonpath='{.data.ADMIN_TOKEN}' | base64 -d)"
   curl -s -X POST http://127.0.0.1:8000/admin/tenants -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
        -d '{"name":"Your Company","admin_email":"you@yourcompany.com","admin_name":"Your Name"}'
   curl -s -X PUT http://127.0.0.1:8000/admin/tenants/1/plan -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"plan":"pro"}'
   kill %1
   ```
   The first answer has an `api_key`, shown once: save it in your password vault. The admin email must exist in your identity provider, marked verified.
9. **Sign in** at `APP_URL`.
11. **Backups and alarms.** Back up the database with your provider's snapshots and test a restore; alarm on the api's `/readyz` and on pod restarts.

## Upgrading and rolling back
```
# 1. set the new tag in kustomization.yaml (images:)
kubectl -n esyshapes delete job esyshapes-migrate --ignore-not-found      # a Job cannot be changed, so replace it
kubectl apply -k .
kubectl -n esyshapes wait --for=condition=complete job/esyshapes-migrate --timeout=600s
kubectl -n esyshapes rollout status deploy/esyshapes-api deploy/esyshapes-web deploy/esyshapes-worker
```
The new api pods wait for the migration before starting, and the old pods keep serving until the new ones are ready. To roll back, set the previous tag and apply again; migrations are written to be backward compatible, so the database does not need rolling back for one version.

## Troubleshooting
| You see | Likely cause and fix |
|---|---|
| `CreateContainerConfigError` | The secret or a key in it is missing: `kubectl -n esyshapes describe pod <pod>` names the key |
| Pod stuck in `Init:0/1` | The migration has not finished or failed: `kubectl -n esyshapes logs job/esyshapes-migrate` |
| `Read-only file system` in a pod's log | The app wants to write somewhere the manifests did not give it. Add an `emptyDir` mount at that path in the Deployment (the manifests already do this for `/tmp` and, for the dashboard, `/app/.next/cache`) |
| Pod rejected: "violates PodSecurity" | Something added to a pod runs as root or asks for privileges; the namespace enforces "restricted" |
| Dashboard shows an error on every page | One of `APP_URL`, `AUTH_SECRET`, `BACKEND_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID` is missing (all five are required) |
| 502 from the ingress | The web pods are not ready: `kubectl -n esyshapes get pods`, and check the ingress class and the NetworkPolicy label for your controller's namespace |
| Cost tab says "price not in our list yet" | The monthly price list was never refreshed: `kubectl -n esyshapes create job --from=cronjob/esyshapes-job-refresh-prices refresh-now`, then read its log (needs outbound https and `pricing:GetProducts` for AWS) |
| Alert destination stays "queued" | `schedule-tick` is not running (`kubectl -n esyshapes get cronjob`), or the destination host is unreachable/blocked (private addresses are refused by design). Check the Alerts page for the error text |
| Scans report `runner_unavailable` | The worker is not using the image with Prowler, or `PROWLER_BIN` is wrong |

## Notes for specific clusters (written from general knowledge, untested)
- **EKS:** use the AWS Load Balancer Controller or ingress-nginx; RDS and ElastiCache for the datastores. For AWS scans prefer an IAM role for the worker's service account (IRSA) over static keys: give the worker its own ServiceAccount with the role annotation, remove `automountServiceAccountToken: false` from `worker.yaml`, and drop the `AWS_*` keys. The role may only do `sts:AssumeRole`.
- **AKS:** an Application Gateway or ingress-nginx; Azure Database for PostgreSQL (`DB_SSLMODE=require`). Azure scans need nothing special on your side.
- **GKE:** GKE Ingress or ingress-nginx (change `ingressClassName` and annotations); Cloud SQL (use the Cloud SQL Auth Proxy or private IP).
- **k3s / on-premises:** Traefik is the default ingress on k3s: change `ingressClassName` to `traefik` and remove the nginx annotations. Without a managed database, run PostgreSQL yourself with backups; do not use the throw-away one.
- **Other ingress controllers:** change `ingressClassName`, the annotations, and the controller-namespace label in `networkpolicy.yaml`.

## Scheduled jobs (CronJobs)
`cronjobs.yaml` creates: `esyshapes-job-tick` (every 5 minutes: due scans and alert delivery), `-leaks`, `-keys`, `-backups`, `-purge`, `-security-daily` (daily) and `-refresh-prices` (monthly, 1st at 03:00 UTC). Run the price refresh once by hand after the first deploy (see the troubleshooting row below). Check with `kubectl -n esyshapes get cronjob`.

## Upgrading from the combined (two-product) version
See the section in [`../README.md`](../README.md). On Kubernetes: apply the new manifests, then delete the old bot objects: `kubectl -n esyshapes delete deploy,svc,ingress -l app.kubernetes.io/component in (slack,teams)` (check the labels with `kubectl get` first).

## Limits
Outbound traffic is not restricted. Traffic inside the cluster is plain HTTP (use a service mesh if your risk assessment requires encryption in transit). There is no autoscaling and no PodDisruptionBudget; add them for production. One worker replica is enough to start. Resource requests and limits are starting points, not measurements.
