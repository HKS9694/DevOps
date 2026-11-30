import pytest

from app import deps, main
from app.compliance.questionnaire import load_pack
from app.compliance.report import build_pdf, t
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.fake_evidence import FakeScanner, MemoryStore

PACK = load_pack()
PDF_SAMPLE = b"%PDF-1.7 sample"


def text(pdf: bytes) -> str:
    """The text drawn on the pages (uncompressed streams), with line breaks collapsed."""
    import re
    parts = re.findall(rb"\(((?:[^()\\]|\\.)*)\) Tj", pdf)
    raw = b" ".join(parts).replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
    return re.sub(r"\s+", " ", raw.decode("latin-1"))


class Env:
    def __init__(self, client, Session, name="A", enable=True):
        self.client = client
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            client.put(f"/admin/tenants/{self.tid}/compliance", json={"enabled": True}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")
        self.aid = client.post("/compliance/assessments", json={"frameworks": ["baseline", "gdpr", "india"]}, headers=self.admin).json()["id"] if enable else None

    def answer(self, cid, value, notes=""):
        return self.client.put(f"/compliance/assessments/{self.aid}/answers/{cid}", json={"value": value, "notes": notes}, headers=self.admin)

    def pdf(self, h=None, aid=None):
        return self.client.get(f"/compliance/assessments/{aid or self.aid}/report.pdf", headers=h or self.admin)


@pytest.fixture()
def env(client, Session):
    main.app.dependency_overrides[deps.get_evidence_store] = lambda: MemoryStore()
    main.app.dependency_overrides[deps.get_virus_scanner] = lambda: FakeScanner()
    return Env(client, Session)


def test_text_helper_escapes_markup_and_latin1_folds():
    assert t("<b>x</b> & y") == "&lt;b&gt;x&lt;/b&gt; &amp; y"
    assert t("नमस्ते") == "??????" and t(None) == "" and t("café") == "café"


def test_report_is_a_real_pdf_with_scores_gaps_disclaimer_and_framework_sections(env):
    env.answer("gov-owner", "yes", "Owner is the COO")
    env.answer("bre-72h", "no")
    r = env.pdf()
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-") and r.content.rstrip().endswith(b"%%EOF")
    assert 'attachment; filename="readiness-report-' in r.headers["content-disposition"] and r.headers["x-content-type-options"] == "nosniff"
    tx = text(r.content)
    for needle in ("Readiness report", "Prepared for A", "not legal advice", "Priority gaps", "EU GDPR", "India: DPDP Act",
                   "Owner is the COO", "legal review needed", "Reference (unverified)", "Breach reporting within 72 hours"):
        assert needle in tx, needle
    assert PACK.version in tx


def test_user_text_cannot_inject_markup_or_pull_in_files(env):
    env.answer("gov-owner", "partly", "<b>bold</b> & <img src='file:///etc/passwd' width='9' height='9'/> <a href='http://evil.example'>x</a>")
    r = env.pdf()
    assert r.status_code == 200
    tx = text(r.content)
    assert "img src='file:///etc/passwd'" in tx and "bold" in tx            # printed as plain text, not interpreted
    assert b"/XObject" not in r.content and b"/URI" not in r.content and b"root:" not in r.content


def test_non_latin_notes_do_not_break_the_report(env):
    env.answer("gov-owner", "yes", "जिम्मेदार व्यक्ति: राहुल 日本語")
    assert env.pdf().status_code == 200


def test_evidence_is_listed_by_name_and_auto_answers_show_their_source(env, provider):
    from app.integrations import MfaSummary
    provider.mfa = MfaSummary(45, 50)
    env.client.post(f"/compliance/assessments/{env.aid}/evidence/gov-owner", params={"filename": "Org chart.pdf"},
                    content=PDF_SAMPLE, headers=env.admin)
    env.client.post(f"/compliance/assessments/{env.aid}/auto-apply", json={"control_ids": ["acc-mfa"]}, headers=env.admin)
    r = env.pdf().content
    tx = text(r)
    assert "Evidence files: Org chart.pdf" in tx and "Suggested automatically" in tx and "45 of 50" in tx
    assert b"%PDF-1.7 sample" not in r                                                            # contents are never embedded


def test_not_applicable_unanswered_and_changed_questions_are_labelled(env, monkeypatch):
    env.answer("gov-policy", "na", "Sole trader")
    tx = text(env.pdf().content)
    assert "Not applicable" in tx and "Not answered" in tx
    changed = PACK.model_copy(update={"controls": tuple(c.model_copy(update={"question": c.question + " (new)"}) if c.id == "gov-policy" else c for c in PACK.controls)})
    monkeypatch.setattr("app.compliance_api.load_pack", lambda: changed)
    assert "Needs review (question changed)" in text(env.pdf().content)


def test_a_company_name_with_markup_is_escaped(env, client, Session):
    from app import models as m
    with Session() as db:
        db.get(m.Tenant, env.tid).name = "Evil <b>&</b> Ltd <img src='file:///etc/passwd'/>"
        db.commit()
    r = env.pdf()
    assert r.status_code == 200 and b"/XObject" not in r.content


def test_export_is_audited_and_not_stored(env, Session):
    from sqlalchemy import select

    from app import models as m
    env.pdf()
    with Session() as db:
        ev = [(a.event, a.detail) for a in db.scalars(select(m.AuditLog)) if a.event == "compliance.report_exported"]
    assert len(ev) == 1 and ev[0][1].endswith("bytes")


def test_full_assessment_of_every_framework_renders(env, client):
    ids = {c.id for c in PACK.controls_for({"baseline", "gdpr", "india"})}
    for cid in ids:
        env.answer(cid, "partly", "n" * 400)
    r = env.pdf()
    assert r.status_code == 200 and len(r.content) > 20_000


def test_permissions_module_gate_and_isolation(env, client, Session):
    off = Env(client, Session, "C", enable=False)
    assert env.pdf(env.emp).status_code == 403 and env.pdf(off.admin).status_code == 403
    assert env.pdf({"X-API-Key": "bad"}).status_code in (401, 403, 422)
    other = Env(client, Session, "B")
    assert env.pdf(other.admin).status_code == 404 and other.pdf(aid=env.aid).status_code == 404


def test_builder_is_pure_over_the_view(env):
    view = env.client.get(f"/compliance/assessments/{env.aid}", headers=env.admin).json()
    a = build_pdf(view, "Acme", "2026-12-01")
    assert a.startswith(b"%PDF-") and "Prepared for Acme" in text(a) and "2026-12-01" in text(a)
