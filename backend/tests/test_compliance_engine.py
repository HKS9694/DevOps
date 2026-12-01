import json
import shutil
from pathlib import Path

import pytest

from app.compliance.questionnaire import (
    AUTO_SOURCES,
    CONTENT_DIR,
    ContentError,
    carry_over,
    control_hash,
    load_pack,
    load_pack_from,
)
from app.compliance.scoring import domain_scores, framework_scores, gap_list, overall_score

PACK = load_pack()
BANNED = ("guarantee", "100%", "fully compliant", "certified", "bulletproof", "unhackable")


# ---- the shipped content
def test_pack_loads_and_covers_every_framework():
    assert PACK.version == "2026-12-v1" and len(PACK.controls) >= 60
    assert {f.id for f in PACK.frameworks} == {"baseline", "gdpr", "uk_gdpr", "us_privacy", "india"}
    for f in PACK.frameworks:
        assert len(PACK.controls_for({f.id})) >= 10, f.id


def test_every_control_is_complete_and_makes_no_guarantees():
    for c in PACK.controls:
        text = " ".join([c.title, c.question, c.why, c.how, c.evidence_hint]).lower()
        assert not any(b in text for b in BANNED), c.id
        assert c.question.endswith("?"), c.id
        assert c.auto_source in (None, *AUTO_SOURCES)
    assert "not legal advice" in PACK.disclaimer.lower() and "not a certification" in PACK.disclaimer.lower()


def test_anything_legal_is_flagged_for_lawyer_review():
    for c in PACK.controls:
        if any(m.framework != "baseline" for m in c.maps):
            assert c.review_needed, c.id
    for f in PACK.frameworks:
        assert f.review_needed == (f.id != "baseline")
        assert f.refs_unverified == (f.id != "baseline")


def test_legal_references_are_clearly_unverified_or_empty_for_the_baseline():
    for c in PACK.controls:
        for m in c.maps:
            assert (m.ref == "") if m.framework == "baseline" else m.ref != "", c.id


def test_country_specific_parameters_live_in_the_content_not_the_code():
    assert PACK.framework("india").parameters["breach_report_hours"] == 6
    assert PACK.framework("gdpr").parameters["breach_report_hours"] == 72
    assert PACK.framework("us_privacy").parameters["breach_report_hours"] is None


def test_shared_controls_map_to_several_frameworks():
    multi = [c for c in PACK.controls if len(c.maps) > 1]
    assert any({m.framework for m in c.maps} == {"baseline", "gdpr", "uk_gdpr"} for c in multi)


def test_control_hash_is_stable_and_sensitive():
    c = PACK.controls[0]
    assert control_hash(c) == control_hash(c) and len(control_hash(c)) == 16
    assert control_hash(c) != control_hash(c.model_copy(update={"question": c.question + " Really?"}))
    assert control_hash(c) != control_hash(c.model_copy(update={"weight": 1 if c.weight != 1 else 2}))


# ---- the loader rejects bad content (fail fast)
@pytest.fixture()
def content(tmp_path):
    d = tmp_path / "c"
    shutil.copytree(CONTENT_DIR, d)
    return d


def edit(d: Path, name: str, fn):
    data = json.loads((d / name).read_text())
    fn(data)
    (d / name).write_text(json.dumps(data))


def test_a_copy_of_the_content_loads(content):
    assert load_pack_from(content).version == PACK.version


@pytest.mark.parametrize("mutate,file", [
    (lambda d: d["controls"].append(dict(d["controls"][0])), "00-baseline.json"),                          # duplicate id
    (lambda d: d["controls"][0].update(domain="nope"), "00-baseline.json"),
    (lambda d: d["controls"][0].update(weight=0), "00-baseline.json"),
    (lambda d: d["controls"][0].update(weight=4), "00-baseline.json"),
    (lambda d: d["controls"][0].update(auto_source="telepathy"), "00-baseline.json"),
    (lambda d: d["controls"][0].update(extra="x"), "00-baseline.json"),                                    # unknown field
    (lambda d: d["controls"][0].update(maps=[]), "00-baseline.json"),
    (lambda d: d["controls"][0].update(maps=[{"framework": "klingon", "ref": ""}]), "00-baseline.json"),
    (lambda d: d["controls"][0].update(maps=[{"framework": "baseline", "ref": ""}] * 2), "00-baseline.json"),
    (lambda d: d["controls"][0].update(id="Bad Id!"), "00-baseline.json"),
    (lambda d: d["controls"][0].pop("question"), "00-baseline.json"),
])
def test_invalid_control_content_is_rejected(content, mutate, file):
    edit(content, file, mutate)
    with pytest.raises(ContentError):
        load_pack_from(content)


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(disclaimer="Fully certified."),                       # must say it is not legal advice
    lambda m: m.update(version="v1"),
    lambda m: m["frameworks"].append(dict(m["frameworks"][0])),              # duplicate framework
    lambda m: m["domains"].append(dict(m["domains"][0])),
    lambda m: m["frameworks"].append({**m["frameworks"][0], "id": "orphan"}),   # framework with no controls
    lambda m: m.update(files=["../../etc/passwd"]),
    lambda m: m.update(files=["missing.json"]),
    lambda m: m.update(unknown="x"),
])
def test_invalid_manifest_is_rejected(content, mutate):
    edit(content, "manifest.json", mutate)
    with pytest.raises(ContentError):
        load_pack_from(content)


def test_garbage_and_missing_files_are_rejected(content, tmp_path):
    (content / "20-us.json").write_text("{not json")
    with pytest.raises(ContentError):
        load_pack_from(content)
    with pytest.raises(ContentError):
        load_pack_from(tmp_path / "nowhere")


def test_error_messages_do_not_echo_file_contents(content):
    (content / "20-us.json").write_text('{"controls": "SECRET-TEXT"}')
    with pytest.raises(ContentError) as e:
        load_pack_from(content)
    assert "SECRET-TEXT" not in str(e.value)


# ---- scoring
ALL = {"baseline", "gdpr", "uk_gdpr", "us_privacy", "india"}


def answers_for(fw, value):
    return {c.id: value for c in PACK.controls_for({fw})}


def test_empty_assessment_scores_zero_with_everything_unanswered():
    s = overall_score(PACK, ALL, {})
    assert (s.percent, s.answered, s.unanswered) == (0, 0, len(PACK.controls))


def test_all_yes_is_100_and_all_no_is_0():
    assert overall_score(PACK, ALL, {c.id: "yes" for c in PACK.controls}).percent == 100
    assert overall_score(PACK, ALL, {c.id: "no" for c in PACK.controls}).percent == 0


def test_partly_counts_half_and_weights_matter():
    ctrls = PACK.controls_for({"india"})
    heavy = next(c for c in ctrls if c.weight == 3)
    light = next(c for c in ctrls if c.weight == 1)
    only = {c.id: "na" for c in ctrls}
    only[heavy.id], only[light.id] = "yes", "no"
    assert framework_scores(PACK, {"india"}, only)["india"].percent == 75            # 3 of (3+1)
    only[heavy.id], only[light.id] = "partly", "yes"
    assert framework_scores(PACK, {"india"}, only)["india"].percent == round(100 * (1.5 + 1) / 4)


def test_not_applicable_is_excluded_not_counted_as_good_or_bad():
    ctrls = PACK.controls_for({"us_privacy"})
    a = {c.id: "yes" for c in ctrls}
    a[ctrls[0].id] = "na"
    s = framework_scores(PACK, {"us_privacy"}, a)["us_privacy"]
    assert s.percent == 100 and s.not_applicable == 1 and s.applicable == len(ctrls) - 1
    assert framework_scores(PACK, {"us_privacy"}, {c.id: "na" for c in ctrls})["us_privacy"].percent == 0   # nothing applicable


def test_one_answer_counts_in_every_framework_it_maps_to():
    shared = next(c for c in PACK.controls if {m.framework for m in c.maps} >= {"gdpr", "uk_gdpr"} and c.weight >= 2)
    a = {shared.id: "yes"}
    sc = framework_scores(PACK, {"gdpr", "uk_gdpr", "india"}, a)
    assert sc["gdpr"].answered == 1 and sc["uk_gdpr"].answered == 1 and sc["india"].answered == 0


def test_the_overall_score_counts_each_control_once():
    shared = next(c for c in PACK.controls if len(c.maps) >= 3)
    one = overall_score(PACK, {m.framework for m in shared.maps}, {shared.id: "yes"})
    assert one.answered == 1 and one.applicable == len(PACK.controls_for({m.framework for m in shared.maps}))


def test_deselecting_a_framework_does_not_change_another_frameworks_score():
    a = answers_for("gdpr", "yes") | answers_for("india", "no")
    both = framework_scores(PACK, {"gdpr", "india"}, a)
    alone = framework_scores(PACK, {"gdpr"}, a)
    assert alone["gdpr"] == both["gdpr"] and "india" not in alone


def test_unknown_answers_count_as_unanswered_not_as_yes():
    c = PACK.controls[0]
    s = overall_score(PACK, ALL, {c.id: "definitely"})
    assert s.answered == 0 and s.unanswered == len(PACK.controls)


# ---- gaps
def test_gap_list_orders_by_weight_then_severity_and_names_frameworks():
    ctrls = PACK.controls_for({"india"})
    a = {c.id: "yes" for c in ctrls}
    h = [c for c in ctrls if c.weight == 3][:3]
    a[h[0].id], a[h[1].id] = "partly", "no"
    del a[h[2].id]                                                          # unanswered
    low = next(c for c in ctrls if c.weight == 1)
    a[low.id] = "no"
    gaps = gap_list(PACK, {"india"}, a)
    assert [g.control_id for g in gaps][:3] == sorted([h[1].id, h[2].id, h[0].id], key=lambda i: {h[1].id: 0, h[2].id: 1, h[0].id: 2}[i])
    assert [g.state for g in gaps][:3] == ["no", "unanswered", "partly"] and gaps[-1].control_id == low.id
    assert all(g.frameworks == ("india",) for g in gaps)


def test_yes_and_na_are_not_gaps_and_other_frameworks_are_ignored():
    a = {c.id: "yes" for c in PACK.controls}
    a[PACK.controls_for({"india"})[0].id] = "na"
    assert gap_list(PACK, ALL, a) == []
    assert all("india" not in g.frameworks for g in gap_list(PACK, {"gdpr"}, {}))


# ---- versions
def test_answers_carry_over_only_when_the_question_is_unchanged(content):
    new = load_pack_from(content)
    edit(content, "20-us.json", lambda d: d["controls"][0].update(question=d["controls"][0]["question"] + " (reworded)"))
    edit(content, "manifest.json", lambda m: m.update(version="2027-06-v2"))
    changed = load_pack_from(content)
    assert changed.version == "2027-06-v2" and new.version != changed.version
    reworded = changed.controls[[c.id for c in changed.controls].index(json.loads((content / "20-us.json").read_text())["controls"][0]["id"])]
    old_answers = {c.id: "yes" for c in PACK.controls} | {"gone-control": "yes"}
    kept = carry_over(PACK, changed, old_answers)
    assert reworded.id not in kept and len(kept) == len(PACK.controls) - 1 and "gone-control" not in kept


def test_a_new_control_has_no_answer_after_carry_over(content):
    edit(content, "20-us.json", lambda d: d["controls"].append({**d["controls"][0], "id": "us-new-thing"}))
    edit(content, "manifest.json", lambda m: m.update(version="2027-06-v2"))
    newer = load_pack_from(content)
    kept = carry_over(PACK, newer, {c.id: "no" for c in PACK.controls})
    assert "us-new-thing" not in kept and len(newer.controls) == len(PACK.controls) + 1


# ---- readiness per control area
def test_area_scores_split_the_same_controls_and_only_cover_areas_in_scope():
    a = {c.id: "yes" for c in PACK.controls if c.domain == "access"} | {c.id: "no" for c in PACK.controls if c.domain == "devices"}
    d = domain_scores(PACK, ALL, a)
    assert d["access"].percent == 100 and d["devices"].percent == 0 and d["governance"].answered == 0 and d["governance"].percent == 0
    assert sum(s.applicable for s in d.values()) == overall_score(PACK, ALL, a).applicable                    # every control sits in exactly one area
    only_india = domain_scores(PACK, {"india"}, {})
    assert set(only_india) == {c.domain for c in PACK.controls_for({"india"})} and set(only_india) <= {x.id for x in PACK.domains}


def test_area_weights_and_not_applicable_work_like_the_overall_score():
    ctrls = [c for c in PACK.controls if c.domain == "access"]
    heavy = next(c for c in ctrls if c.weight == max(x.weight for x in ctrls))
    a = {c.id: "na" for c in PACK.controls} | {heavy.id: "partly"}
    d = domain_scores(PACK, ALL, a)["access"]
    assert d.percent == 50 and d.applicable == 1 and d.not_applicable == len(ctrls) - 1
