import pytest
from sqlalchemy import select

from app import crypto
from app import models as m
from app.compliance.questionnaire import load_pack
from app.integrations import MfaSummary
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of

PACK = load_pack()
MFA_CTL = "acc-mfa"
LOG_CTLS = ("log-retain", "in-certin-logs")
ENC_CTL, RUNBOOK_CTL = "dat-encrypt", "inc-plan"


class Env:
    def __init__(self, client, Session, name="A", enable=True, frameworks=("baseline", "india")):
        self.client, self.Session = client, Session
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            client.put(f"/admin/tenants/{self.tid}/compliance", json={"enabled": True}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")
        self.aid = client.post("/compliance/assessments", json={"frameworks": list(frameworks)}, headers=self.admin).json()["id"] if enable else None

    def suggest(self, h=None, aid=None):
        return self.client.post(f"/compliance/assessments/{aid or self.aid}/auto-suggest", headers=h or self.admin)

    def apply(self, ids, h=None, aid=None):
        return self.client.post(f"/compliance/assessments/{aid or self.aid}/auto-apply", json={"control_ids": ids}, headers=h or self.admin)

    def answer(self, cid, value, notes=""):
        return self.client.put(f"/compliance/assessments/{self.aid}/answers/{cid}", json={"value": value, "notes": notes}, headers=self.admin)

    def answers(self):
        d = self.client.get(f"/compliance/assessments/{self.aid}", headers=self.admin).json()
        return {c["id"]: c["answer"] for dom in d["domains"] for c in dom["controls"] if c["answer"]}

    def watchdog(self, connected=True, scan=True, findings=()):
        with self.Session() as db:
            t = db.get(m.Tenant, self.tid)
            t.watchdog_enabled = True
            db.add(m.AwsConnection(tenant_id=self.tid, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/x",
                                   external_id_enc=crypto.encrypt("e"), status="connected" if connected else "rejected"))
            if scan:
                db.add(m.WatchdogScan(tenant_id=self.tid, status="done", finished_at=m.now()))
            for check, status in findings:
                db.add(m.WatchdogFinding(tenant_id=self.tid, check_id=check, resource="r", severity="high", status=status))
            db.commit()


@pytest.fixture()
def env(client, Session):
    return Env(client, Session)


def by_control(r):
    return {s["control_id"]: s for s in r.json()["suggestions"]}


def test_only_controls_with_an_auto_source_in_the_chosen_frameworks_get_suggestions(env, provider):
    provider.mfa = MfaSummary(5, 5)
    s = by_control(env.suggest())
    assert set(s) == {MFA_CTL, *LOG_CTLS, ENC_CTL, RUNBOOK_CTL}
    only_baseline = Env(env.client, env.Session, "B", frameworks=("us_privacy",))
    assert by_control(only_baseline.suggest()) == {}


@pytest.mark.parametrize("enrolled,total,value", [(50, 50, "yes"), (45, 50, "partly"), (0, 50, "no"), (1, 50, "partly")])
def test_mfa_suggestion_follows_the_counts(env, provider, enrolled, total, value):
    provider.mfa = MfaSummary(enrolled, total)
    s = by_control(env.suggest())[MFA_CTL]
    assert (s["suggested"], s["available"], s["source"]) == (value, True, "mfa")
    assert f"{enrolled} of {total}" in s["detail"] and "@" not in s["detail"]                # counts only, no names


def test_no_accounts_or_a_provider_failure_means_no_suggestion_not_a_guess(env, provider):
    provider.mfa = MfaSummary(0, 0)
    s = by_control(env.suggest())[MFA_CTL]
    assert (s["suggested"], s["available"], s["reason"]) == (None, False, "no_accounts")
    provider.fail = True
    r = env.suggest()
    assert r.status_code == 200 and by_control(r)[MFA_CTL]["reason"] == "fake_failure"


def test_suggesting_writes_nothing(env, provider):
    provider.mfa = MfaSummary(5, 5)
    env.suggest()
    assert env.answers() == {}
    with env.Session() as db:
        assert "compliance.answer_set" not in [a.event for a in db.scalars(select(m.AuditLog))]


def test_applying_records_the_answer_as_auto_with_what_was_checked(env, provider):
    provider.mfa = MfaSummary(45, 50)
    r = env.apply([MFA_CTL]).json()
    assert r["applied"] == [MFA_CTL] and r["skipped"] == []
    a = env.answers()[MFA_CTL]
    assert a["value"] == "partly" and a["source"] == "auto" and "45 of 50" in a["source_detail"]
    with env.Session() as db:
        assert any(x.event == "compliance.answer_set" and x.detail == f"{MFA_CTL} unanswered->partly (auto)" for x in db.scalars(select(m.AuditLog)))
    assert r["assessment"]["overall"]["answered"] == 1


def test_the_client_cannot_choose_the_value_and_extra_fields_are_refused(env, provider):
    provider.mfa = MfaSummary(0, 50)
    r = env.client.post(f"/compliance/assessments/{env.aid}/auto-apply", json={"control_ids": [MFA_CTL], "value": "yes"}, headers=env.admin)
    assert r.status_code == 422
    env.apply([MFA_CTL])
    assert env.answers()[MFA_CTL]["value"] == "no"


def test_apply_validates_the_control_list(env, provider):
    assert env.apply(["gov-owner"]).status_code == 422                       # no automatic source
    assert env.apply(["does-not-exist"]).status_code == 422
    assert env.apply([]).status_code == 422
    assert env.apply(["acc-mfa"] * 21).status_code == 422
    assert env.apply(["us-notice"]).status_code == 422


def test_unavailable_suggestions_are_skipped_and_reported(env, provider):
    provider.fail = True
    r = env.apply([MFA_CTL]).json()
    assert r["applied"] == [] and r["skipped"] == [{"control_id": MFA_CTL, "reason": "fake_failure"}]
    assert env.answers() == {}


def test_an_admin_can_override_an_auto_answer_and_notes_survive_a_refresh(env, provider):
    provider.mfa = MfaSummary(50, 50)
    env.answer(MFA_CTL, "partly", "contractors excluded")
    env.apply([MFA_CTL])
    a = env.answers()[MFA_CTL]
    assert a["value"] == "yes" and a["source"] == "auto" and a["notes"] == "contractors excluded"
    env.answer(MFA_CTL, "partly", "contractors excluded")
    assert env.answers()[MFA_CTL]["source"] == "manual"


def test_log_retention_is_never_a_yes_and_needs_a_ready_cloud_watchdog(env, provider):
    s = by_control(env.suggest())["log-retain"]
    assert (s["suggested"], s["reason"]) == (None, "cloud_watchdog_not_ready")
    env.watchdog()
    s = by_control(env.suggest())
    for cid in LOG_CTLS:
        assert s[cid]["suggested"] == "partly" and "confirm" in s[cid]["detail"].lower()


@pytest.mark.parametrize("findings,value", [
    ([("cloudtrail_multi_region_enabled", "new")], "no"),
    ([("cloudwatch_log_group_retention_policy_specific_days_enabled", "acknowledged")], "partly"),
    ([("cloudtrail_multi_region_enabled", "new"), ("cloudwatch_log_group_retention_policy_specific_days_enabled", "new")], "no"),
    ([("cloudtrail_multi_region_enabled", "resolved")], "partly"),
    ([("s3_bucket_default_encryption", "new")], "partly"),
])
def test_log_retention_follows_open_findings(env, provider, findings, value):
    env.watchdog(findings=findings)
    assert by_control(env.suggest())["in-certin-logs"]["suggested"] == value


@pytest.mark.parametrize("kw", [{"connected": False}, {"scan": False}])
def test_a_rejected_role_or_no_scan_gives_no_suggestion(env, provider, kw):
    env.watchdog(**kw)
    assert by_control(env.suggest())["log-retain"]["available"] is False


def test_other_tenants_findings_do_not_leak_into_suggestions(env, client, Session, provider):
    other = Env(client, Session, "B")
    other.watchdog(findings=[("cloudtrail_multi_region_enabled", "new")])
    env.watchdog()
    assert by_control(env.suggest())["log-retain"]["suggested"] == "partly"


def test_permissions_module_gate_isolation_and_archive(env, client, Session, provider):
    provider.mfa = MfaSummary(5, 5)
    off = Env(client, Session, "C", enable=False)
    for call in (lambda h: env.suggest(h), lambda h: env.apply([MFA_CTL], h)):
        assert call(env.emp).status_code == 403
        assert call(off.admin).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)
    other = Env(client, Session, "B")
    assert env.suggest(other.admin).status_code == 404 and env.apply([MFA_CTL], other.admin).status_code == 404
    assert env.answers() == {}
    client.post(f"/compliance/assessments/{env.aid}/archive", headers=env.admin)
    assert env.apply([MFA_CTL]).status_code == 409
    assert env.suggest().status_code == 200


def test_the_suggestion_endpoints_use_only_read_calls(env, provider):
    provider.mfa = MfaSummary(5, 5)
    env.suggest()
    assert provider.sent == [] and provider.revoked == [] and provider.disabled == set()


# ---- encryption: from Cloud Watchdog's encryption checks, never a plain yes
def test_encryption_needs_a_ready_cloud_watchdog_and_is_never_a_yes(env, provider):
    s = by_control(env.suggest())[ENC_CTL]
    assert (s["suggested"], s["reason"]) == (None, "cloud_watchdog_not_ready")
    env.watchdog()
    s = by_control(env.suggest())[ENC_CTL]
    assert s["suggested"] == "partly" and "laptops" in s["detail"] and "confirm" in s["detail"].lower() and s["source"] == "encryption"


@pytest.mark.parametrize("findings,value", [
    ([("s3_bucket_default_encryption", "new")], "no"),
    ([("ec2_ebs_volume_encryption", "acknowledged")], "no"),
    ([("elbv2_ssl_listeners", "new")], "partly"),
    ([("elbv2_ssl_listeners", "new"), ("rds_instance_storage_encrypted", "new")], "no"),
    ([("s3_bucket_default_encryption", "resolved")], "partly"),
    ([("cloudtrail_multi_region_enabled", "new")], "partly"),
])
def test_encryption_follows_open_findings(env, provider, findings, value):
    env.watchdog(findings=findings)
    assert by_control(env.suggest())[ENC_CTL]["suggested"] == value


def test_other_tenants_encryption_findings_do_not_leak(env, client, Session, provider):
    other = Env(client, Session, "B")
    other.watchdog(findings=[("s3_bucket_default_encryption", "new")])
    env.watchdog()
    assert by_control(env.suggest())[ENC_CTL]["suggested"] == "partly"


# ---- incident runbook: only that a document is attached, never judged
def attach(env, control="inc-plan", status="clean", tid=None, aid=None):
    with env.Session() as db:
        db.add(m.EvidenceFile(tenant_id=tid or env.tid, assessment_id=aid or env.aid, control_id=control, object_key=f"k{control}{status}{tid}{aid}", display_name="plan.pdf",
                              detected_type="pdf", size_bytes=10, sha256="0" * 64, status=status, uploaded_by="a@x.com"))
        db.commit()


def test_runbook_needs_an_attached_document_and_is_never_better_than_partly(env, provider):
    s = by_control(env.suggest())[RUNBOOK_CTL]
    assert (s["suggested"], s["reason"]) == (None, "no_evidence_uploaded")
    attach(env)
    s = by_control(env.suggest())[RUNBOOK_CTL]
    assert s["suggested"] == "partly" and "cannot read" in s["detail"] and "plan.pdf" not in s["detail"] and s["source"] == "runbook"


def test_a_document_for_another_control_or_a_rejected_one_does_not_count(env, provider):
    attach(env, control="log-retain")
    attach(env, status="infected")
    assert by_control(env.suggest())[RUNBOOK_CTL]["suggested"] is None


def test_another_tenants_document_does_not_count(env, client, Session, provider):
    other = Env(client, Session, "B")
    attach(other)
    assert by_control(env.suggest())[RUNBOOK_CTL]["suggested"] is None


def test_the_new_suggestions_can_be_applied_and_overridden_like_the_others(env, provider):
    env.watchdog()
    env.apply([ENC_CTL])
    a = env.answers()[ENC_CTL]
    assert a["value"] == "partly" and a["source"] == "auto"
    env.answer(ENC_CTL, "yes", "also checked laptops")
    assert env.answers()[ENC_CTL]["source"] == "manual"


# ---- per-area scores in the API and the PDF
def test_each_area_shows_its_own_percentage_and_the_report_lists_them(env, provider):
    env.answer("acc-mfa", "yes")
    env.answer("acc-admin", "no")
    d = env.client.get(f"/compliance/assessments/{env.aid}", headers=env.admin).json()
    access = next(x for x in d["domains"] if x["id"] == "access")
    assert 0 < access["score"]["percent"] < 100 and access["score"]["answered"] == 2
    assert all(set(x["score"]) == {"percent", "answered", "unanswered", "applicable", "not_applicable"} for x in d["domains"])
    pdf = env.client.get(f"/compliance/assessments/{env.aid}/report", headers=env.admin)
    assert pdf.status_code == 200 and b"Readiness by area" in pdf.content
