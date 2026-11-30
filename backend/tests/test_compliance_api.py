import pytest
from sqlalchemy import select

from app import models as m
from app.compliance.questionnaire import load_pack
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

PACK = load_pack()
SECRET = "sk-live-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"


class Env:
    def __init__(self, client, Session, name="A", enable=True):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            r = client.put(f"/admin/tenants/{self.tid}/compliance", json={"enabled": True}, headers=ADMIN)
            assert r.status_code == 200
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")

    def profile(self, frameworks, region=""):
        return self.client.put("/compliance/profile", json={"frameworks": frameworks, "home_region": region}, headers=self.admin)

    def new(self, **body):
        return self.client.post("/compliance/assessments", json=body, headers=self.admin)

    def answer(self, aid, cid, value, notes=""):
        return self.client.put(f"/compliance/assessments/{aid}/answers/{cid}", json={"value": value, "notes": notes}, headers=self.admin)

    def get(self, aid):
        return self.client.get(f"/compliance/assessments/{aid}", headers=self.admin).json()


@pytest.fixture()
def env(client, Session):
    return Env(client, Session)


def audit_events(Session):
    with Session() as db:
        return [(a.event, a.detail) for a in db.scalars(select(m.AuditLog))]


def test_pack_and_profile(env, client):
    p = client.get("/compliance/pack", headers=env.admin).json()
    assert p["version"] == PACK.version and "not legal advice" in p["disclaimer"].lower()
    assert {f["id"] for f in p["frameworks"]} == {"baseline", "gdpr", "uk_gdpr", "us_privacy", "india"}
    assert env.profile(["india", "baseline", "india"], "in").json() == {"frameworks": ["india", "baseline"], "home_region": "IN"}
    assert client.get("/compliance/profile", headers=env.admin).json() == {"frameworks": ["india", "baseline"], "home_region": "IN"}
    for bad in ([], ["klingon"], ["gdpr", "nope"]):
        assert env.profile(bad).status_code == 422
    assert env.profile(["gdpr"], "Narnia").status_code == 422
    assert client.put("/compliance/profile", json={"frameworks": ["gdpr"], "x": 1}, headers=env.admin).status_code == 422
    assert ("compliance.profile_changed", "india,baseline IN") in audit_events(env.Session)


def test_new_assessment_defaults_to_the_profile_and_shows_only_those_controls(env):
    env.profile(["india"])
    a = env.new().json()
    assert a["frameworks"] == ["india"] and a["pack_version"] == PACK.version and a["overall_percent"] == 0
    d = env.get(a["id"])
    ids = {c["id"] for dom in d["domains"] for c in dom["controls"]}
    assert ids == {c.id for c in PACK.controls_for({"india"})} and "us-notice" not in ids
    c = d["domains"][0]["controls"][0]
    assert set(c) >= {"question", "why", "how", "weight", "evidence_hint", "review_needed", "frameworks", "answer"} and c["answer"] is None
    assert d["overall"]["unanswered"] == len(ids) and d["gaps"] and d["frameworks_info"][0]["id"] == "india"
    assert "not legal advice" in d["disclaimer"].lower() and d["outdated"] is False


def test_frameworks_can_be_chosen_per_assessment_and_must_be_known(env):
    assert env.new(frameworks=["gdpr", "us_privacy"]).json()["frameworks"] == ["gdpr", "us_privacy"]
    assert env.new(frameworks=["moon"]).status_code == 422
    assert env.new().status_code == 422                       # no profile and none given


def test_answer_updates_score_in_every_framework_it_maps_to_and_is_audited(env):
    a = env.new(frameworks=["gdpr", "uk_gdpr", "india"]).json()["id"]
    shared = next(c for c in PACK.controls if {m_.framework for m_ in c.maps} >= {"gdpr", "uk_gdpr"} and c.weight == 3)
    d = env.answer(a, shared.id, "yes").json()
    by = {f["id"]: f["score"] for f in d["frameworks_info"]}
    assert by["gdpr"]["answered"] == 1 and by["uk_gdpr"]["answered"] == 1 and by["india"]["answered"] == 0
    assert by["gdpr"]["percent"] > 0 and by["india"]["percent"] == 0
    ctl = next(c for dom in d["domains"] for c in dom["controls"] if c["id"] == shared.id)
    assert ctl["answer"]["value"] == "yes" and ctl["answer"]["source"] == "manual" and ctl["answer"]["updated_by"] == "admin@a.com"
    env.answer(a, shared.id, "no")
    assert (("compliance.answer_set", f"{shared.id} unanswered->yes (manual)") in audit_events(env.Session)
            and ("compliance.answer_set", f"{shared.id} yes->no (manual)") in audit_events(env.Session))


def test_not_applicable_needs_a_reason_and_is_excluded_from_the_score(env):
    a = env.new(frameworks=["us_privacy"]).json()["id"]
    cid = PACK.controls_for({"us_privacy"})[0].id
    assert env.answer(a, cid, "na").status_code == 422
    d = env.answer(a, cid, "na", "We do not serve US consumers").json()
    assert d["frameworks_info"][0]["score"]["not_applicable"] == 1
    assert cid not in [g["control_id"] for g in d["gaps"]]


def test_answer_validation(env):
    a = env.new(frameworks=["us_privacy"]).json()["id"]
    cid = PACK.controls_for({"us_privacy"})[0].id
    assert env.answer(a, cid, "maybe").status_code == 422
    assert env.answer(a, "no-such-control", "yes").status_code == 404
    assert env.answer(a, "in-notice", "yes").status_code == 404                  # a control outside the chosen frameworks
    assert env.client.put(f"/compliance/assessments/{a}/answers/{cid}", json={"value": "yes", "notes": "x" * 1001}, headers=env.admin).status_code == 422
    assert env.client.put(f"/compliance/assessments/{a}/answers/{cid}", json={"value": "yes", "extra": 1}, headers=env.admin).status_code == 422


def test_secrets_in_notes_are_redacted_before_storage_and_never_audited(env):
    a = env.new(frameworks=["baseline"]).json()["id"]
    cid = PACK.controls_for({"baseline"})[0].id
    d = env.answer(a, cid, "partly", f"admin key is {SECRET} please rotate").json()
    ctl = next(c for dom in d["domains"] for c in dom["controls"] if c["id"] == cid)
    assert SECRET not in ctl["answer"]["notes"]
    with env.Session() as db:
        blob = " ".join(x.notes for x in db.scalars(select(m.AssessmentAnswer)))
        blob += " ".join(f"{x.event} {x.detail}" for x in db.scalars(select(m.AuditLog)))
    assert SECRET not in blob


def test_clear_answer_and_archive(env):
    a = env.new(frameworks=["baseline"]).json()["id"]
    cid = PACK.controls_for({"baseline"})[0].id
    env.answer(a, cid, "yes")
    assert env.client.delete(f"/compliance/assessments/{a}/answers/{cid}", headers=env.admin).json() == {"cleared": True}
    assert env.client.delete(f"/compliance/assessments/{a}/answers/{cid}", headers=env.admin).status_code == 404
    assert env.client.post(f"/compliance/assessments/{a}/archive", headers=env.admin).json() == {"status": "archived"}
    assert env.answer(a, cid, "yes").status_code == 409
    assert env.client.delete(f"/compliance/assessments/{a}/answers/{cid}", headers=env.admin).status_code == 409
    assert env.get(a)["status"] == "archived"
    assert [e for e, _ in audit_events(env.Session)].count("compliance.assessment_archived") == 1


def test_a_new_assessment_can_copy_answers_and_drops_those_outside_its_frameworks(env):
    a = env.new(frameworks=["baseline", "india"]).json()["id"]
    base = next(c for c in PACK.controls if {x.framework for x in c.maps} == {"baseline"})
    ind = next(c for c in PACK.controls if {x.framework for x in c.maps} == {"india"})
    env.answer(a, base.id, "yes", "n1")
    env.answer(a, ind.id, "no")
    b = env.new(copy_from=a, frameworks=["baseline"]).json()
    d = env.get(b["id"])
    answered = {c["id"]: c["answer"]["value"] for dom in d["domains"] for c in dom["controls"] if c["answer"]}
    assert answered == {base.id: "yes"}
    c = env.new(copy_from=a).json()                              # same frameworks as the source by default
    assert c["frameworks"] == ["baseline", "india"] and env.get(c["id"])["overall"]["answered"] == 2


def test_an_answer_stops_counting_when_the_question_changes(env, monkeypatch):
    a = env.new(frameworks=["us_privacy"]).json()["id"]
    cid = PACK.controls_for({"us_privacy"})[0].id
    env.answer(a, cid, "yes")
    changed = PACK.model_copy(update={"controls": tuple(c.model_copy(update={"question": c.question + " (new wording)"}) if c.id == cid else c for c in PACK.controls)})
    monkeypatch.setattr("app.compliance_api.load_pack", lambda: changed)
    d = env.get(a)
    ctl = next(c for dom in d["domains"] for c in dom["controls"] if c["id"] == cid)
    assert ctl["answer"] is None and ctl["needs_review"] is True
    assert cid in [g["control_id"] for g in d["gaps"]] and d["overall"]["answered"] == 0
    assert env.new(copy_from=a).json()["overall_percent"] == 0     # not copied either


def test_outdated_flag_when_the_pack_moved_on(env, monkeypatch):
    a = env.new(frameworks=["baseline"]).json()["id"]
    monkeypatch.setattr("app.compliance_api.load_pack", lambda: PACK.model_copy(update={"version": "2027-01-v2"}))
    assert env.get(a)["outdated"] is True


def test_list_assessments_with_percent(env, client):
    a = env.new(frameworks=["us_privacy"]).json()["id"]
    for c in PACK.controls_for({"us_privacy"}):
        env.answer(a, c.id, "yes")
    row = client.get("/compliance/assessments", headers=env.admin).json()[0]
    assert row["id"] == a and row["overall_percent"] == 100 and row["frameworks"] == ["us_privacy"]


def test_permissions_and_module_gate(env, client, Session):
    a = env.new(frameworks=["baseline"]).json()["id"]
    off = Env(client, Session, "B", enable=False)
    calls = [lambda h: client.get("/compliance/pack", headers=h), lambda h: client.get("/compliance/profile", headers=h),
             lambda h: client.put("/compliance/profile", json={"frameworks": ["gdpr"]}, headers=h),
             lambda h: client.get("/compliance/assessments", headers=h),
             lambda h: client.post("/compliance/assessments", json={"frameworks": ["gdpr"]}, headers=h),
             lambda h: client.get(f"/compliance/assessments/{a}", headers=h),
             lambda h: client.put(f"/compliance/assessments/{a}/answers/gov-owner", json={"value": "yes"}, headers=h),
             lambda h: client.delete(f"/compliance/assessments/{a}/answers/gov-owner", headers=h),
             lambda h: client.post(f"/compliance/assessments/{a}/archive", headers=h)]
    for call in calls:
        assert call(env.emp).status_code == 403
        assert call(off.admin).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)


def test_tenant_isolation_on_every_assessment_endpoint(env, client, Session):
    a = env.new(frameworks=["baseline"]).json()["id"]
    cid = PACK.controls_for({"baseline"})[0].id
    env.answer(a, cid, "yes")
    other = Env(client, Session, "B")
    assert client.get("/compliance/assessments", headers=other.admin).json() == []
    for r in (client.get(f"/compliance/assessments/{a}", headers=other.admin),
              client.put(f"/compliance/assessments/{a}/answers/{cid}", json={"value": "no"}, headers=other.admin),
              client.delete(f"/compliance/assessments/{a}/answers/{cid}", headers=other.admin),
              client.post(f"/compliance/assessments/{a}/archive", headers=other.admin),
              client.post("/compliance/assessments", json={"copy_from": a, "frameworks": ["baseline"]}, headers=other.admin)):
        assert r.status_code == 404
    assert env.get(a)["overall"]["answered"] == 1 and env.get(a)["status"] == "open"
    other.profile(["gdpr"])
    assert client.get("/compliance/profile", headers=env.admin).json()["frameworks"] == []


def test_admin_switch_needs_the_token_and_is_audited(env, client):
    assert client.put(f"/admin/tenants/{env.tid}/compliance", json={"enabled": False}).status_code == 401
    assert client.put("/admin/tenants/9999/compliance", json={"enabled": True}, headers=ADMIN).status_code == 404
    client.put(f"/admin/tenants/{env.tid}/compliance", json={"enabled": False}, headers=ADMIN)
    assert client.get("/compliance/pack", headers=env.admin).status_code == 403
    assert "tenant.compliance_disabled" in [e for e, _ in audit_events(env.Session)]
