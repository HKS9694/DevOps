"""Regression guards from the Phase 11 review (docs/threat-model.md).

1. Every documented endpoint refuses callers with no or wrong credentials.
2. Every place that reads a tenant-owned table by id, or without `tenant_id` in the statement, has been
   reviewed by a person and is listed below with the reason it is safe. A NEW such place fails this test:
   review it, then add it to the list with a reason (or add the tenant filter).
"""
import ast
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app import main

APP = Path(__file__).resolve().parents[1] / "app"

# ---------------------------------------------------------------- 1. credentials on every endpoint
PUBLIC = {("GET", "/public/free-scan/consent"), ("GET", "/public/enquiry/consent")}             # the only endpoint that is meant to answer without credentials
HEADERS = {"none": {}, "bad key": {"X-API-Key": "nope"}, "bad bearer": {"Authorization": "Bearer x.y.z"},
           "bad admin token": {"X-Admin-Token": "nope"}, "bad bot token": {"X-Bot-Token": "nope"},
           "bad key and email": {"X-API-Key": "nope", "X-User-Email": "admin@a.com"}}


def test_every_endpoint_refuses_missing_or_wrong_credentials(client, monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "real-admin-token-value")
    monkeypatch.setenv("BOT_SERVICE_TOKEN", "real-bot-token-value")
    c = TestClient(main.app, raise_server_exceptions=False)
    paths = main.app.openapi()["paths"]
    assert len(paths) >= 60                                  # the probe really covers the application
    open_ = []
    for path, ops in paths.items():
        url = re.sub(r"\{[^}]+\}", "1", path)
        for method in ops:
            if method not in ("get", "post", "put", "delete", "patch") or (method.upper(), path) in PUBLIC:
                continue
            for label, h in HEADERS.items():
                r = c.request(method.upper(), url, headers=h, json={} if method in ("post", "put", "patch") else None)
                if r.status_code < 400 or r.status_code >= 500:
                    open_.append((method.upper(), path, label, r.status_code))
    assert open_ == [], f"endpoints that answered without valid credentials: {open_}"


def test_unconfigured_service_tokens_fail_closed(client, monkeypatch):
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("BOT_SERVICE_TOKEN", raising=False)
    c = TestClient(main.app, raise_server_exceptions=False)
    assert c.get("/admin/llm-usage", headers={"X-Admin-Token": ""}).status_code == 503
    assert c.get("/bot/notifications", headers={"X-Bot-Token": ""}).status_code == 503


# ---------------------------------------------------------------- 2. tenant filters
TENANT_TABLES = {"User", "Ticket", "ActionRequest", "AuditLog", "SlackWorkspace", "Notification", "IdentityIntegration", "LLMUsage",
                 "TicketQA", "UserIdentity", "StaffAssignment", "TeamsBot", "TeamsConversation", "VerifiedDomain", "Exposure",
                 "AwsConnection", "WatchdogScan", "WatchdogFinding", "Assessment", "AssessmentAnswer", "EvidenceFile"}

# (file, text of the first line of the statement) -> why it is safe. Reviewed 2026-12-01.
FK = "follows a foreign key from a row that was already fetched with a tenant filter"
BUILT = "the filter list passed to where(*where) starts with the tenant condition"
GLOBAL = "deliberate global lookup by an opaque, unique key; the result then carries the tenant"
SCOPED = "the parent assessment was fetched with a tenant check immediately before"
REVIEWED = {
    ("app/owner_api.py", 'stmt = select(m.AuditLog).where(m.AuditLog.actor.like("owner:%"))'): "owner console by design: lists only rows whose actor is the owner (never employees' or admins' own actions); the router needs the owner role + allowlisted email",
    ("app/auth.py", "user = db.get(m.User, ident.user_id)"): "the identity row (issuer + subject, unique) names its user",
    ("app/auth.py", "ident = db.scalar(select(m.UserIdentity).where(m.UserIdentity.issuer == claims.issuer,"): GLOBAL,
    ("app/auth.py", "users = db.scalars(select(m.User).where(m.User.email == claims.email)).all()"): "first-login linking: more than one match is refused as ambiguous",
    ("app/auth.py", "if db.scalar(select(m.UserIdentity).where(m.UserIdentity.user_id == user.id,"): "scoped by the user's own id (the user was resolved from the identity just verified)",
    ("app/compliance_api.py", "for f in db.scalars(select(m.EvidenceFile).where(m.EvidenceFile.assessment_id == a.id,"): "the tenant condition is on the next line of the same query (and the assessment was tenant-checked)",
    ("app/main.py", "if db.scalar(select(m.SlackWorkspace).where(m.SlackWorkspace.team_id == body.team_id)):"): "admin-token endpoint checking that a workspace id is not already registered by anyone: global by design",
    ("app/bot_api.py", "a = db.get(m.ActionRequest, n.action_id)"): FK,
    ("app/bot_api.py", "ws = db.scalar(select(m.SlackWorkspace).where(m.SlackWorkspace.team_id == team_id))"): GLOBAL,
    ("app/bot_api.py", 'item["requester_name"] = db.get(m.User, ticket.requester_id).name'): FK,
    ("app/bot_api.py", 'item["target_name"] = db.get(m.User, a.target_user_id).name'): FK,
    ("app/compliance_api.py", 'if db.get(m.Assessment, f.assessment_id).status != "open":'): FK,
    ("app/compliance_api.py", "row = db.scalar(select(m.AssessmentAnswer).where(m.AssessmentAnswer.assessment_id == a.id,"): SCOPED,
    ("app/dashboard_api.py", "requester = db.get(m.User, t.requester_id)"): FK,
    ("app/dashboard_api.py", "ticket = db.get(m.Ticket, a.ticket_id) if a.ticket_id else None"): FK,
    ("app/dashboard_api.py", "t = db.scalar(select(m.Ticket).where(*where))"): BUILT,
    ("app/dashboard_api.py", "out.append(_approval(db, a) | {"): FK,
    ("app/dashboard_api.py", 'return {"id": a.id, "action_type": a.action_type, "status": a.status,'): FK,
    ("app/dashboard_api.py", "rows = db.execute(select(m.Ticket, m.User.name).join("): BUILT,
    ("app/qa.py", "t = db.get(m.Ticket, tid)"): "tid comes from a batch query over all tenants on purpose (the QA job); each ticket is then scored with its own tenant's settings",
    ("app/security_api.py", "rows = db.scalars(select(m.Exposure).where(*where).order_by(m.Exposure.id.desc())"): BUILT,
    ("app/services.py", "ticket = db.get(m.Ticket, a.ticket_id) if a.ticket_id else None"): FK,
    ("app/services.py", "target = db.get(m.User, a.target_user_id)"): FK,
    ("app/services.py", "approver = db.get(m.User, target.manager_id)"): FK,
    ("app/teams_api.py", "bot = db.scalar(select(m.TeamsBot).where(m.TeamsBot.bot_key == bot_key))"): GLOBAL,
    ("app/watchdog_api.py", "rows = db.scalars(select(m.WatchdogFinding).where(*where).order_by(rank, m.WatchdogFinding.id.desc())"): BUILT,
}


def tenant_sites() -> set[tuple[str, str]]:
    sites = set()
    for f in sorted(APP.rglob("*.py")):
        src = f.read_text()
        tree, lines = ast.parse(src), src.splitlines()
        rel = f"app/{f.relative_to(APP).as_posix()}"
        stmts = [n for n in ast.walk(tree) if isinstance(n, ast.stmt)
                 and not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.For, ast.With, ast.Try, ast.ClassDef))]
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            model = None
            if isinstance(fn, ast.Attribute) and fn.attr == "get" and node.args:
                a0 = node.args[0]
                if isinstance(a0, ast.Attribute) and getattr(a0.value, "id", "") == "m" and a0.attr in TENANT_TABLES:
                    model = ("get", a0.attr)
            elif getattr(fn, "id", "") == "select" and node.args:
                a0 = node.args[0]
                if isinstance(a0, ast.Attribute) and getattr(a0.value, "id", "") == "m" and a0.attr in TENANT_TABLES:
                    model = ("select", a0.attr)
            if model is None:
                continue
            st = next((s for s in stmts if s.lineno <= node.lineno <= (s.end_lineno or s.lineno)), None)
            first, last = (st.lineno, st.end_lineno) if st is not None else (node.lineno, node.lineno)   # e.g. a call inside an `if` test
            seg = "\n".join(lines[first - 1:last])
            if model[0] == "select" and "tenant_id" in seg:
                continue
            sites.add((rel, lines[first - 1].strip()))
    return sites


def test_every_unfiltered_tenant_read_has_been_reviewed():
    found = tenant_sites()
    new = sorted(found - set(REVIEWED))
    assert not new, ("New read of a tenant table without a tenant filter. Add `tenant_id` to the query, or review it "
                     "and add it to REVIEWED with the reason it is safe:\n" + "\n".join(map(str, new)))
    stale = sorted(set(REVIEWED) - found)
    assert not stale, f"REVIEWED lists code that no longer exists (remove it): {stale}"


def test_the_scan_notices_an_unfiltered_query(tmp_path, monkeypatch):
    bad = tmp_path / "evil.py"
    bad.write_text("from sqlalchemy import select\nfrom app import models as m\n\n\ndef f(db, tid):\n    return db.scalar(select(m.Ticket).where(m.Ticket.id == tid))\n\n\ndef g(db, tid):\n    return db.get(m.Ticket, tid)\n")
    monkeypatch.setattr(__import__("tests.test_security_guards", fromlist=["x"]), "APP", tmp_path)
    found = tenant_sites()
    assert {s for _, s in found} == {"return db.scalar(select(m.Ticket).where(m.Ticket.id == tid))", "return db.get(m.Ticket, tid)"}


def test_raw_sql_is_limited_to_the_places_reviewed():
    """Raw SQL text is where injection and missing tenant filters hide. Allowed: the readiness probe and two partial-index clauses."""
    allowed = {"app/main.py": 1, "app/models.py": 2}
    for f in APP.rglob("*.py"):
        rel = f"app/{f.relative_to(APP).as_posix()}"
        hits = len(re.findall(r"(?<![\w.])text\(", f.read_text()))
        assert hits <= allowed.get(rel, 0), (rel, hits)


def test_no_column_can_hold_a_secret_in_the_clear():
    """Schema-level guard (rule 3). Every column whose name suggests a secret must be stored hashed (`*_hash`) or encrypted (`*_enc`),
    or be one of the reviewed exceptions below. A new column such as `password` or `api_key` fails here until someone decides why it is safe."""
    from app.db import Base
    suspicious = re.compile(r"(password|passwd|secret|token|api_?key|private_?key|credential|cookie|session)", re.I)
    reviewed = {
        ("tenants", "leak_revoke_sessions"): "a yes/no setting",
        ("shadow_ai_events", "token_id"): "a number pointing at the enrolment token row (which stores only a hash)",
        ("llm_usage", "input_tokens"): "a count of model tokens", ("llm_usage", "output_tokens"): "a count of model tokens",
        ("verified_domains", "token"): "the DNS verification value, published in public DNS by design; it proves ownership and unlocks nothing",
    }
    bad = []
    for table in Base.metadata.sorted_tables:
        for col in table.columns:
            if suspicious.search(col.name) and not col.name.endswith(("_hash", "_enc")) and (table.name, col.name) not in reviewed:
                bad.append((table.name, col.name))
    assert bad == [], f"columns that look like secrets and are not hashed or encrypted: {bad}"
    for table in Base.metadata.sorted_tables:                         # the reviewed exceptions must still exist (the list cannot rot)
        for t, c in reviewed:
            if t == table.name:
                assert c in table.columns
    assert {c.name for c in Base.metadata.tables["exposures"].columns} >= {"email", "breach_name", "data_classes"}
    assert not any(suspicious.search(c.name) for c in Base.metadata.tables["exposures"].columns)      # leaked-credential rows can hold no secret at all
    assert not any(suspicious.search(c.name) for c in Base.metadata.tables["free_scans"].columns if c.name != "token_hash")
