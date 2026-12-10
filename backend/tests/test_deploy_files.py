"""The deploy/ folder: guides, Docker Compose, Kubernetes manifests and scripts. Nothing here starts a container or talks to a cluster
(none was available), so these tests pin the things that can be checked offline: files parse, references resolve, secrets are
scoped, no real secret is committed, every setting named in the guides exists in the code, and the scripts behave."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
K8S = DEPLOY / "kubernetes"
COMPOSE = DEPLOY / "docker-compose" / "compose.yaml"
ENV_EXAMPLE = (ROOT / ".env.example").read_text()


def docs(path: Path):
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def k8s_files():
    return sorted(f for f in [*K8S.glob("*.yaml"), *(K8S / "optional").glob("*.yaml")] if f.name not in ("kustomization.yaml", "secret.example.yaml"))


def all_k8s():
    return [(f, d) for f in k8s_files() for d in docs(f)]


def pod_specs():
    for f, d in all_k8s():
        if d["kind"] in ("Deployment", "StatefulSet"):
            yield f, d["metadata"]["name"], d["spec"]["template"]["spec"], d["spec"]["template"]["metadata"]["labels"]
        elif d["kind"] == "Job":
            yield f, d["metadata"]["name"], d["spec"]["template"]["spec"], d["spec"]["template"]["metadata"]["labels"]
        elif d["kind"] == "CronJob":
            t = d["spec"]["jobTemplate"]["spec"]["template"]
            yield f, d["metadata"]["name"], t["spec"], t["metadata"]["labels"]


def env_of(spec):
    out = {}
    for c in [*spec.get("initContainers", []), *spec["containers"]]:
        for e in c.get("env", []):
            out.setdefault(c["name"], []).append(e)
    return out


# ---------------------------------------------------------------- Kubernetes
def test_every_manifest_parses_and_is_in_the_esyshapes_namespace():
    assert len(all_k8s()) >= 30
    for f, d in all_k8s():
        assert d.get("apiVersion") and d.get("kind") and d["metadata"].get("name"), f
        if d["kind"] != "Namespace":
            assert d["metadata"]["namespace"] == "esyshapes", (f.name, d["metadata"]["name"])


def test_the_kustomization_lists_only_files_that_exist_and_leaves_the_secret_and_optional_parts_out():
    k = yaml.safe_load((K8S / "kustomization.yaml").read_text())
    for r in k["resources"]:
        assert (K8S / r).exists(), r
    assert "secret.example.yaml" not in k["resources"] and not any(r.startswith("optional/") for r in k["resources"])
    assert k["namespace"] == "esyshapes"
    placeholders = {i["name"] for i in k["images"]}
    used = {c["image"].split(":")[0] for _, _, spec, _ in pod_specs() for c in [*spec.get("initContainers", []), *spec["containers"]]
            if c["image"].startswith("REGISTRY/")}
    assert used <= placeholders, used - placeholders           # every placeholder image has a replacement entry


def test_selectors_match_their_pods_and_services_find_a_pod_with_that_port():
    deployments = {d["metadata"]["name"]: d for _, d in all_k8s() if d["kind"] in ("Deployment", "StatefulSet")}
    for name, d in deployments.items():
        sel, labels = d["spec"]["selector"]["matchLabels"], d["spec"]["template"]["metadata"]["labels"]
        assert sel.items() <= labels.items(), name
    for _, s in [(f, d) for f, d in all_k8s() if d["kind"] == "Service"]:
        target = [d for d in deployments.values() if s["spec"]["selector"].items() <= d["spec"]["template"]["metadata"]["labels"].items()]
        assert target, s["metadata"]["name"]
        ports = {p["containerPort"] for c in target[0]["spec"]["template"]["spec"]["containers"] for p in c.get("ports", [])}
        for p in s["spec"]["ports"]:
            assert p["targetPort"] in ports, (s["metadata"]["name"], p)


def test_ingress_backends_and_network_policies_point_at_things_that_exist():
    services = {d["metadata"]["name"]: d for _, d in all_k8s() if d["kind"] == "Service"}
    for _, d in all_k8s():
        if d["kind"] == "Ingress":
            for rule in d["spec"]["rules"]:
                for p in rule["http"]["paths"]:
                    svc = services[p["backend"]["service"]["name"]]
                    assert p["backend"]["service"]["port"]["number"] in {x["port"] for x in svc["spec"]["ports"]}
    api_policy = next(d for _, d in all_k8s() if d["metadata"]["name"] == "api-from-dashboard-and-bots")
    allowed = api_policy["spec"]["ingress"][0]["from"][0]["podSelector"]["matchExpressions"][0]["values"]
    assert set(allowed) == {"web", "slack", "teams"}                    # not the worker, jobs or anything else


def test_every_secret_and_config_reference_resolves_and_the_required_ones_are_not_optional():
    secret = yaml.safe_load((K8S / "secret.example.yaml").read_text())["stringData"]
    config = yaml.safe_load((K8S / "configmap.yaml").read_text())["data"]
    required = {"DB_PASSWORD", "ADMIN_TOKEN", "ENCRYPTION_KEY", "BOT_SERVICE_TOKEN", "AUTH_SECRET"}
    for f, name, spec, _ in pod_specs():
        for cname, envs in env_of(spec).items():
            for e in envs:
                ref = e.get("valueFrom", {})
                if "secretKeyRef" in ref:
                    r = ref["secretKeyRef"]
                    assert r["name"] == "esyshapes-secrets" and r["key"] in secret, (name, e["name"])
                    if r["key"] in required:
                        assert not r.get("optional"), (name, r["key"])
                if "configMapKeyRef" in ref:
                    r = ref["configMapKeyRef"]
                    assert r["name"] == "esyshapes-config" and r["key"] in config, (name, e["name"], r["key"])


def test_the_secret_example_holds_only_placeholders_and_no_real_value_is_committed():
    secret = yaml.safe_load((K8S / "secret.example.yaml").read_text())["stringData"]
    assert set(secret.values()) == {"CHANGE_ME"}
    for path in DEPLOY.rglob("*"):
        if path.is_file() and path.suffix in (".yaml", ".md", ".sh", ".example", ".tf", ""):
            for line in path.read_text(errors="ignore").splitlines():
                m = re.match(r"\s*(ADMIN_TOKEN|ENCRYPTION_KEY|BOT_SERVICE_TOKEN|AUTH_SECRET|POSTGRES_PASSWORD|DB_PASSWORD|FREE_SCAN_PEPPER)\s*[:=]\s*(\S+)", line)
                if m and not path.name == "gen-secrets.sh":
                    value = m.group(2).strip("\"'")
                    assert value in ("CHANGE_ME", "", "<value>") or value.startswith("$"), (path.name, line)


def test_secrets_are_scoped_to_the_pods_that_need_them():
    envs = {name: {e["name"] for es in env_of(spec).values() for e in es} for _, name, spec, _ in pod_specs()}
    backend_only = {"ADMIN_TOKEN", "DB_PASSWORD", "FREE_SCAN_PEPPER", "HIBP_API_KEY", "ANTHROPIC_API_KEY", "SMTP_PASSWORD"}
    assert not (envs["esyshapes-web"] & (backend_only | {"ENCRYPTION_KEY", "BOT_SERVICE_TOKEN"}))      # the dashboard holds none of them
    assert not ({"AUTH_SECRET", "OIDC_CLIENT_SECRET", "SLACK_SIGNING_SECRET"} & envs["esyshapes-api"])
    assert "ADMIN_TOKEN" not in envs["esyshapes-slack"] and "ADMIN_TOKEN" not in envs["esyshapes-teams"]
    assert "SLACK_SIGNING_SECRET" not in envs["esyshapes-teams"]
    init = {e["name"] for _, n, spec, _ in pod_specs() if n == "esyshapes-api" for e in env_of(spec)["wait-for-migrations"]}
    assert init == {"DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_SSLMODE", "DB_PASSWORD"}           # the waiting step needs the database only


def test_every_pod_is_non_root_unprivileged_and_never_uses_a_floating_image_tag():
    for f, name, spec, _ in pod_specs():
        assert spec.get("automountServiceAccountToken") is False, name
        pod_ctx = spec.get("securityContext", {})
        for c in [*spec.get("initContainers", []), *spec["containers"]]:
            ctx = c.get("securityContext", {})
            assert (ctx.get("runAsNonRoot") or pod_ctx.get("runAsNonRoot")) is True, (name, c["name"])
            assert ctx.get("allowPrivilegeEscalation") is False and ctx.get("capabilities") == {"drop": ["ALL"]}, (name, c["name"])
            assert (ctx.get("seccompProfile") or pod_ctx.get("seccompProfile")) == {"type": "RuntimeDefault"}, (name, c["name"])
            assert c.get("resources", {}).get("limits") or "datastores" in f.name, (name, c["name"])
            assert not c["image"].endswith(":latest") and ":" in c["image"].rsplit("/", 1)[-1], c["image"]
    ns = docs(K8S / "namespace.yaml")[0]
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_the_api_is_never_exposed_outside_the_cluster():
    api_service = next(d for _, d in all_k8s() if d["kind"] == "Service" and d["metadata"]["name"] == "esyshapes-api")
    assert api_service["spec"]["type"] == "ClusterIP"
    for _, d in all_k8s():
        if d["kind"] == "Ingress":
            backends = {p["backend"]["service"]["name"] for r in d["spec"]["rules"] for p in r["http"]["paths"]}
            assert "esyshapes-api" not in backends
        if d["kind"] == "Service":
            assert d["spec"].get("type", "ClusterIP") == "ClusterIP"


def test_the_workers_and_apis_wait_for_the_migration_and_the_migration_is_a_single_attempt_job():
    for _, name, spec, _ in pod_specs():
        if name in ("esyshapes-api", "esyshapes-worker"):
            init = spec["initContainers"][0]
            assert "alembic current" in init["command"][-1] and "(head)" in init["command"][-1]
    job = next(d for _, d in all_k8s() if d["kind"] == "Job")
    assert job["spec"]["template"]["spec"]["containers"][0]["command"] == ["alembic", "upgrade", "head"]


def test_the_scheduled_jobs_cover_the_schedule_check_and_every_daily_job_and_never_overlap():
    crons = {d["metadata"]["name"]: d for _, d in all_k8s() if d["kind"] == "CronJob"}
    commands = {n: d["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"][-1] for n, d in crons.items()}
    assert set(commands.values()) == {"schedule-tick", "leaks", "keys", "backups", "purge", "qa", "security-daily"}
    assert crons["esyshapes-job-tick"]["spec"]["schedule"] == "*/5 * * * *"
    assert all(d["spec"]["concurrencyPolicy"] == "Forbid" for d in crons.values())
    jobs_source = (ROOT / "backend/app/jobs.py").read_text()
    for cmd in commands.values():
        assert f'"{cmd}"' in jobs_source, cmd                                # the command exists in app/jobs.py


def test_manifests_are_valid_against_the_kubernetes_api_schema_when_the_validator_is_installed():
    kv = pytest.importorskip("kubernetes_validate")            # pip install kubernetes-validate (not a project dependency)
    for f in [*k8s_files(), K8S / "secret.example.yaml"]:
        for d in docs(f):
            kv.validate(d, "1.31", strict=True)


# ---------------------------------------------------------------- Docker Compose
def test_compose_services_dependencies_and_ports_make_sense():
    c = yaml.safe_load(COMPOSE.read_text())
    services = c["services"]
    for name, s in services.items():
        for dep in (s.get("depends_on") or {}):
            assert dep in services, (name, dep)
    assert services["migrate"]["command"] == ["alembic", "upgrade", "head"] and services["migrate"]["restart"] == "no"
    assert services["api"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["api"]["ports"] == ["127.0.0.1:8000:8000"]              # this machine only, never the internet
    assert "ports" not in services["postgres"] and "ports" not in services["redis"]
    assert set(services["slack"]["profiles"]) == {"slack"} and set(services["caddy"]["profiles"]) == {"https"}
    assert services["worker"]["build"]["dockerfile"] == "worker-with-prowler.Dockerfile"


def test_compose_scopes_secrets_per_service():
    s = yaml.safe_load(COMPOSE.read_text())["services"]
    web, api = set(s["web"]["environment"]), set(s["api"]["environment"])
    assert not (web & {"ADMIN_TOKEN", "ENCRYPTION_KEY", "BOT_SERVICE_TOKEN", "DB_PASSWORD"})
    assert not (api & {"AUTH_SECRET", "OIDC_CLIENT_SECRET"})
    assert {"ADMIN_TOKEN", "ENCRYPTION_KEY", "DB_PASSWORD"} <= api
    assert "ADMIN_TOKEN" not in s["slack"]["environment"] and "ADMIN_TOKEN" not in s["teams"]["environment"]


def test_every_variable_the_compose_file_reads_is_in_its_env_example_or_has_a_default():
    text = COMPOSE.read_text()
    example = (DEPLOY / "docker-compose" / "env.example").read_text()
    for m in re.finditer(r"\$\{([A-Z_]+)(:-|:\?)?", text):
        name, op = m.group(1), m.group(2)
        if op == ":?":
            assert re.search(rf"^{name}=", example, re.M), f"{name} is required by compose.yaml but missing from env.example"


@pytest.mark.skipif(not shutil.which("docker"), reason="docker CLI not installed")
def test_compose_file_is_valid_for_docker_compose_with_every_profile(tmp_path):
    env = tmp_path / ".env"
    env.write_text(re.sub(r"=CHANGE_ME", "=abcdefghijklmnopqrstuvwxyz0123456789abcd", (DEPLOY / "docker-compose" / "env.example").read_text()))
    r = subprocess.run(["docker", "compose", "--env-file", str(env), "-f", str(COMPOSE), "--profile", "slack", "--profile", "teams",
                        "--profile", "https", "--profile", "jobs", "config", "-q"], capture_output=True, text=True)
    if "docker" in r.stderr.lower() and "not a docker command" in r.stderr.lower():
        pytest.skip("docker compose plugin not installed")
    assert r.returncode == 0, r.stderr


def test_the_worker_image_adds_prowler_in_its_own_environment_with_the_repository_pin():
    text = (DEPLOY / "docker" / "worker-with-prowler.Dockerfile").read_text()
    scanner = (ROOT / "infra/docker/scanner/Dockerfile").read_text()
    pinned = re.search(r"ARG PROWLER_VERSION=(\S+)", scanner).group(1)
    assert f"ARG PROWLER_VERSION={pinned}" in text and "python -m venv /opt/prowler" in text
    assert "PROWLER_BIN=/opt/prowler/bin/prowler" in text and "USER 10001" in text and '"app.worker"' in text


# ---------------------------------------------------------------- the guides
def setting_names_in(path: Path) -> set[str]:
    return set(re.findall(r"`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`", path.read_text()))


def known_settings() -> str:
    blob = [ENV_EXAMPLE]
    for base in ("backend/app", "bots", "web/src", "infra/modules", "infra/scripts", ".github/workflows"):
        for p in (ROOT / base).rglob("*"):
            if p.is_file() and p.suffix in (".py", ".ts", ".tsx", ".tf", ".yml") and "node_modules" not in p.parts and "tests" not in p.parts:
                blob.append(p.read_text(errors="ignore"))
    return "\n".join(blob)


def test_every_setting_the_guides_name_exists_in_the_code_or_the_env_example():
    haystack = known_settings()
    standard = {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION", "POSTGRES_PASSWORD", "POSTGRES_DB", "POSTGRES_USER",
                "CHANGE_ME", "COMPOSE_FILE", "APP_HOST", "BOTS_HOST", "WEB_PORT", "WEB_BIND", "REGISTRY", "TAG", "PUSH", "PROWLER_VERSION", "BACKEND_IMAGE", "REDIS_URL"}
    for md in [DEPLOY / "README.md", DEPLOY / "CONFIG.md", DEPLOY / "docker-compose" / "README.md", K8S / "README.md",
               DEPLOY / "aws" / "README.md", DEPLOY / "other-platforms" / "README.md"]:
        for name in setting_names_in(md) - standard:
            assert name in haystack, f"{md.relative_to(ROOT)} names {name}, which nothing in the code or .env.example uses"


def test_every_dashboard_setting_the_guides_call_required_really_is_required_by_the_code():
    config_ts = (ROOT / "web/src/lib/config.ts").read_text()
    required = set(re.findall(r'required\("([A-Z_]+)"\)', config_ts))
    assert required == {"APP_URL", "AUTH_SECRET", "BACKEND_URL", "OIDC_ISSUER", "OIDC_CLIENT_ID"}
    readme = (DEPLOY / "README.md").read_text() + (DEPLOY / "CONFIG.md").read_text()
    for name in required:
        assert name in readme


def test_relative_links_in_the_guides_point_at_files_that_exist():
    for md in DEPLOY.rglob("*.md"):
        for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", md.read_text()):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            assert (md.parent / target).resolve().exists(), f"{md.relative_to(ROOT)} links to missing {target}"


def test_every_guide_says_plainly_that_it_was_not_applied_to_a_real_environment():
    for md in [DEPLOY / "README.md", DEPLOY / "docker-compose" / "README.md", K8S / "README.md", DEPLOY / "aws" / "README.md",
               DEPLOY / "other-platforms" / "README.md"]:
        text = md.read_text().lower()
        assert any(w in text for w in ("not applied", "never applied", "not run yet", "not tested", "untested", "not started")), md.name
    text = (DEPLOY / "README.md").read_text() + (DEPLOY / "CONFIG.md").read_text()
    assert not re.search(r"100\s?%\s*secure|guarantee[sd]?\b(?! of)|certified", text, re.I)


# ---------------------------------------------------------------- the scripts
def run(script, *args, env=None):
    return subprocess.run(["bash", str(DEPLOY / "scripts" / script), *args], capture_output=True, text=True, env={**os.environ, **(env or {})})


def test_scripts_are_valid_bash_and_executable():
    for s in (DEPLOY / "scripts").glob("*.sh"):
        assert subprocess.run(["bash", "-n", str(s)]).returncode == 0, s.name
        assert os.access(s, os.X_OK), f"{s.name} is not executable"


def generated():
    out = run("gen-secrets.sh")
    assert out.returncode == 0, out.stderr
    return dict(line.split("=", 1) for line in out.stdout.splitlines() if line and not line.startswith("#"))


def test_gen_secrets_prints_fresh_distinct_values_the_application_accepts():
    a, b = generated(), generated()
    assert set(a) == {"ADMIN_TOKEN", "ENCRYPTION_KEY", "BOT_SERVICE_TOKEN", "AUTH_SECRET", "FREE_SCAN_PEPPER", "OWNER_CONSOLE_PATH", "POSTGRES_PASSWORD"}
    assert len(set(a.values())) == len(a) and not (set(a.values()) & set(b.values()))        # distinct, and different every run
    assert all(len(a[k]) >= 32 for k in a if k != "POSTGRES_PASSWORD") and re.fullmatch(r"[0-9a-f]{40}", a["POSTGRES_PASSWORD"])
    from cryptography.fernet import Fernet
    Fernet(a["ENCRYPTION_KEY"].encode())                                                       # a valid Fernet key
    import importlib

    from app import crypto
    old = os.environ.get("ENCRYPTION_KEY")
    os.environ["ENCRYPTION_KEY"] = a["ENCRYPTION_KEY"]
    try:
        importlib.reload(crypto)
        assert crypto.decrypt(crypto.encrypt("hello")) == "hello"
    finally:
        if old is None:
            os.environ.pop("ENCRYPTION_KEY", None)
        else:
            os.environ["ENCRYPTION_KEY"] = old
        importlib.reload(crypto)


def good_env(tmp_path, **override):
    v = generated()
    values = {"DB_HOST": "db.internal", "DB_USER": "helpdesk", "DB_PASSWORD": v["POSTGRES_PASSWORD"], "DB_NAME": "helpdesk",
              "ADMIN_TOKEN": v["ADMIN_TOKEN"], "ENCRYPTION_KEY": v["ENCRYPTION_KEY"], "BOT_SERVICE_TOKEN": v["BOT_SERVICE_TOKEN"],
              "BACKEND_URL": "http://api:8000", "APP_URL": "https://app.example.com", "AUTH_SECRET": v["AUTH_SECRET"],
              "OIDC_ISSUER": "https://login.example.com/realms/h", "OIDC_CLIENT_ID": "it-web", "OIDC_AUDIENCE": "it-api"}
    values.update(override)
    p = tmp_path / ".env"
    p.write_text("\n".join(f"{k}={val}" for k, val in values.items() if val is not None) + "\n")
    return p, values


def test_preflight_passes_a_good_file_and_never_prints_a_value(tmp_path):
    p, values = good_env(tmp_path)
    r = run("preflight.sh", str(p))
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout
    for secret in (values["ADMIN_TOKEN"], values["ENCRYPTION_KEY"], values["AUTH_SECRET"], values["DB_PASSWORD"]):
        assert secret not in r.stdout + r.stderr


@pytest.mark.parametrize("override,fragment", [
    ({"ADMIN_TOKEN": None}, "ADMIN_TOKEN is missing"),
    ({"ADMIN_TOKEN": "short"}, "ADMIN_TOKEN is shorter"),
    ({"ENCRYPTION_KEY": "x" * 44}, "not a valid Fernet key"),
    ({"AUTH_SECRET": "CHANGE_ME"}, "AUTH_SECRET still has a placeholder"),
    ({"OIDC_ISSUER": None}, "OIDC_ISSUER is missing"),
    ({"APP_URL": "http://app.example.com"}, "APP_URL should start with https://"),
    ({"DB_HOST": None}, "set DATABASE_URL"),
    ({"DATABASE_URL": "sqlite:///./x.db", "DB_HOST": None}, "SQLite"),
])
def test_preflight_finds_each_mistake_by_name_and_fails(tmp_path, override, fragment):
    p, values = good_env(tmp_path, **override)
    r = run("preflight.sh", str(p))
    assert r.returncode == 1 and fragment in r.stdout, r.stdout
    for secret in (values.get("ADMIN_TOKEN"), values.get("AUTH_SECRET"), values.get("ENCRYPTION_KEY")):
        if secret and len(secret) > 12:
            assert secret not in r.stdout


def test_preflight_rejects_the_untouched_env_example_and_level_one_ignores_dashboard_settings(tmp_path):
    r = run("preflight.sh", str(DEPLOY / "docker-compose" / "env.example"))
    assert r.returncode == 1 and "still has a placeholder" in r.stdout
    p, _ = good_env(tmp_path, BOT_SERVICE_TOKEN=None, BACKEND_URL=None, APP_URL=None, AUTH_SECRET=None, OIDC_ISSUER=None, OIDC_CLIENT_ID=None, OIDC_AUDIENCE=None)
    assert run("preflight.sh", str(p), "1").returncode == 0
    assert run("preflight.sh", str(p), "2").returncode == 1
    assert run("preflight.sh", str(tmp_path / "missing.env")).returncode == 2


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_the_settings_file_the_guides_tell_people_to_create_is_ignored_by_git():
    r = subprocess.run(["git", "check-ignore", "-q", "deploy/docker-compose/.env"], cwd=ROOT)
    assert r.returncode == 0, "deploy/docker-compose/.env must be git-ignored: it holds secrets"


def test_the_compose_guide_names_the_snap_cause_the_check_script_and_the_first_run_errors():
    text = (DEPLOY / "docker-compose" / "README.md").read_text()
    assert "snap" in text and "/var/lib/snapd/void" in text and "check-docker.sh" in text
    assert "v2.20" in text
    for error in ("no configuration file provided: not found", "required variable", "Cannot connect to the Docker daemon"):
        assert error in text, error
    assert "COMPOSE_FILE" in text and "WSL" in text
    assert "old Compose" not in text and "too old to know" not in text       # the real cause was snap, not an old plugin
    assert "docker compose up -d --build" in text


def fake_docker(tmp_path, name, compose_version="2.29.1", daemon_ok=True, folder="bin"):
    """A stand-in `docker` on a temporary PATH. `folder` decides the path the script resolves (a /snap/ path means snap)."""
    d = tmp_path / folder
    d.mkdir(parents=True, exist_ok=True)
    exe = d / "docker"
    exe.write_text(f"""#!/usr/bin/env bash
if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "{compose_version}"; exit 0; fi
if [ "$1" = "info" ]; then exit {0 if daemon_ok else 1}; fi
exit 0
""")
    exe.chmod(0o755)
    return d


def run_check(path_dir, **env):
    full = {**os.environ, "PATH": f"{path_dir}:/usr/bin:/bin", **env}
    full.pop("COMPOSE_FILE", None) if "COMPOSE_FILE" not in env else None
    return subprocess.run(["bash", str(DEPLOY / "scripts" / "check-docker.sh")], capture_output=True, text=True, env=full)


def test_check_docker_passes_a_healthy_setup(tmp_path):
    r = run_check(fake_docker(tmp_path, "ok"))
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout


def test_check_docker_flags_snap_docker_as_the_cause_of_the_missing_compose_file(tmp_path):
    r = run_check(fake_docker(tmp_path, "snap", folder="snap/bin"))
    assert r.returncode == 1 and "installed from snap" in r.stdout and "/var/lib/snapd/void" in r.stdout and "snap remove docker" in r.stdout


@pytest.mark.parametrize("kwargs,fragment", [
    ({"compose_version": "2.5.0"}, "older than"),
    ({"compose_version": "1.29.2"}, "older than"),
    ({"compose_version": ""}, "'docker compose' does not work"),
    ({"daemon_ok": False}, "Docker daemon"),
])
def test_check_docker_names_each_other_problem(tmp_path, kwargs, fragment):
    r = run_check(fake_docker(tmp_path, "x", **kwargs))
    assert r.returncode == 1 and fragment in r.stdout, r.stdout


def test_check_docker_flags_a_stray_compose_file_variable_and_a_missing_docker(tmp_path):
    r = run_check(fake_docker(tmp_path, "x"), COMPOSE_FILE="/nowhere/compose.yaml")
    assert r.returncode == 1 and "COMPOSE_FILE is set" in r.stdout
    empty = tmp_path / "empty"
    empty.mkdir()
    r = subprocess.run([shutil.which("bash"), str(DEPLOY / "scripts" / "check-docker.sh")], capture_output=True, text=True, env={"PATH": str(empty)})
    assert r.returncode == 1 and "not installed" in r.stdout


# ---------------------------------------------------------------- owner console settings and the first-company script
def test_owner_console_settings_reach_the_right_services_only():
    s = yaml.safe_load(COMPOSE.read_text())["services"]
    assert "OWNER_CONSOLE_PATH" in s["web"]["environment"] and "OWNER_CONSOLE_PATH" not in s["api"]["environment"]
    assert "OWNER_EMAILS" in s["api"]["environment"] and "OWNER_EMAILS" not in s["web"]["environment"]
    assert "OWNER_EMAILS" not in s["slack"]["environment"] and "OWNER_CONSOLE_PATH" not in s["slack"]["environment"]
    cm = yaml.safe_load((K8S / "configmap.yaml").read_text())["data"]
    assert "OWNER_CONSOLE_PATH" in cm and "OWNER_EMAILS" in cm
    assert cm["OWNER_CONSOLE_PATH"] == "" and cm["OWNER_EMAILS"] == ""            # off until the owner chooses
    assert cm["ESYIT_MANAGE_ENABLED"] == "true"                                  # the switch exists and defaults to on
    web, api = (K8S / "web.yaml").read_text(), (K8S / "api.yaml").read_text()
    assert "ESYIT_MANAGE_ENABLED" in web and "ESYIT_MANAGE_ENABLED" not in api
    assert "OWNER_CONSOLE_PATH" in web and "OWNER_EMAILS" not in web
    assert "OWNER_EMAILS" in api and "OWNER_CONSOLE_PATH" not in api


def test_aws_gives_the_dashboard_the_console_path_and_documents_both_settings():
    infra = Path(__file__).resolve().parents[2] / "infra"
    assert "OWNER_CONSOLE_PATH" in (infra / "modules" / "ecs" / "main.tf").read_text()
    for env in ("staging", "prod"):
        t = (infra / "envs" / env / "example.tfvars").read_text()
        assert "OWNER_EMAILS" in t and "OWNER_CONSOLE_PATH" in t


@pytest.mark.parametrize("value,ok", [("", True), ("k3p9x2m7q1w8z5c4a1", True), ("admin", False), ("Has-Dash-1234567890", False), ("A" * 20, False)])
def test_preflight_checks_the_owner_console_path(tmp_path, value, ok):
    p, _ = good_env(tmp_path, OWNER_CONSOLE_PATH=value, OWNER_EMAILS="me@example.com")
    r = run("preflight.sh", str(p))
    assert (r.returncode == 0) == ok, r.stdout
    if not ok:
        assert "OWNER_CONSOLE_PATH must be" in r.stdout and value not in r.stdout


def test_preflight_notes_a_half_configured_console(tmp_path):
    p, _ = good_env(tmp_path, OWNER_CONSOLE_PATH="k3p9x2m7q1w8z5c4a1", OWNER_EMAILS=None)
    assert "OWNER_EMAILS is empty" in run("preflight.sh", str(p)).stdout
    p, _ = good_env(tmp_path, OWNER_CONSOLE_PATH=None, OWNER_EMAILS="me@example.com")
    assert "console is off" in run("preflight.sh", str(p)).stdout


def test_every_script_named_in_the_docs_exists():
    root = Path(__file__).resolve().parents[2]
    for md in [*(root / "deploy").rglob("*.md"), *(root / "docs").glob("*.md")]:
        pattern = r"(?:deploy/)?scripts/([A-Za-z0-9_-]+\.sh)" if "deploy" in md.parts else r"deploy/scripts/([A-Za-z0-9_-]+\.sh)"
        for name in set(re.findall(pattern, md.read_text())):
            assert (DEPLOY / "scripts" / name).exists(), f"{md.relative_to(root)} names scripts/{name}, which does not exist"


def _stub_api(received):
    import http.server
    import json
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def _do(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            received.append((self.command, self.path, self.headers.get("X-Admin-Token"), body))
            out = {"id": 7, "name": "X", "api_key": "itk_SECRETKEYVALUE"} if self.path == "/admin/tenants" else {"plan": "pro"}
            data = json.dumps(out).encode()
            self.send_response(201 if self.command == "POST" else 200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_POST = do_PUT = _do

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_onboard_company_script_creates_sets_the_plan_and_never_prints_the_key():
    got = []
    srv = _stub_api(got)
    try:
        r = run("onboard-company.sh", f"http://127.0.0.1:{srv.server_port}", "Acme Ltd", "boss@acme.example", "pro", env={"ADMIN_TOKEN": "tok-for-test"})
    finally:
        srv.shutdown()
    assert r.returncode == 0, r.stderr
    assert "Created company 7" in r.stdout and "itk_" not in r.stdout + r.stderr and "SECRETKEYVALUE" not in r.stdout + r.stderr
    assert [(m_, p) for m_, p, _, _ in got] == [("POST", "/admin/tenants"), ("PUT", "/admin/tenants/7/plan")]
    assert all(t == "tok-for-test" for _, _, t, _ in got) and '"Acme Ltd"' in got[0][3] and '"pro"' in got[1][3]


@pytest.mark.parametrize("args,env", [
    (["http://api.example.com", "A", "a@b.co"], {"ADMIN_TOKEN": "x"}),                     # plain http to a real host
    (["https://api.example.com", "A", "a@b.co", "gold"], {"ADMIN_TOKEN": "x"}),            # unknown plan
    (["https://api.example.com", "A"], {"ADMIN_TOKEN": "x"}),                              # missing email
    (["https://api.example.com", "A", "a@b.co"], {"ADMIN_TOKEN": ""}),                     # no token
])
def test_onboard_company_script_refuses_bad_input_before_calling_anything(args, env):
    r = run("onboard-company.sh", *args, env=env)
    assert r.returncode == 2, (r.stdout, r.stderr)


def test_onboard_company_script_reports_an_api_failure():
    r = run("onboard-company.sh", "http://127.0.0.1:9", "A", "a@b.co", env={"ADMIN_TOKEN": "x"})
    assert r.returncode == 1 and "failed" in r.stderr


def test_api_and_worker_both_get_the_aws_identity_for_cloud_checks():
    """Check role runs in the api, scans run in the worker: the platform's AWS identity (sts:AssumeRole only) must reach both."""
    for name in ("api.yaml", "worker.yaml"):
        docs = [d for d in yaml.safe_load_all((K8S / name).read_text()) if d and d.get("kind") == "Deployment"]
        env = {e["name"]: e for c in docs[0]["spec"]["template"]["spec"]["containers"] for e in c["env"]}
        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
            ref = env[key]["valueFrom"]["secretKeyRef"]
            assert ref["key"] == key and ref.get("optional") is True, (name, key)
        assert "WATCHDOG_AWS_ACCOUNT_ID" in env and "AWS_DEFAULT_REGION" in env, name
