"""Readiness score and gap list. Pure functions over a content pack and a dict of answers.

Weighted: yes = 1, partly = 0.5, no = 0; "na" (not applicable) is excluded from the denominator;
unanswered counts as 0 but is reported separately so a half-finished assessment cannot look good.
A control that maps to several frameworks is answered once and counts in each selected framework.
The overall score counts each control once. This is an advisory readiness figure, not a compliance result."""
from dataclasses import dataclass

from app.compliance.questionnaire import Control, Pack

VALUE = {"yes": 1.0, "partly": 0.5, "no": 0.0}


@dataclass(frozen=True)
class Score:
    percent: int
    answered: int
    unanswered: int
    applicable: int            # controls in scope that are not marked not-applicable
    not_applicable: int


@dataclass(frozen=True)
class Gap:
    control_id: str
    title: str
    weight: int
    state: str                 # no | partly | unanswered
    frameworks: tuple[str, ...]


def _score(controls: list[Control], answers: dict[str, str]) -> Score:
    got = total = 0.0
    answered = unanswered = na = 0
    for c in controls:
        a = answers.get(c.id)
        if a == "na":
            na += 1
            continue
        total += c.weight
        if a in VALUE:
            answered += 1
            got += c.weight * VALUE[a]
        else:
            unanswered += 1
    pct = round(100 * got / total) if total else 0
    return Score(pct, answered, unanswered, answered + unanswered, na)


def framework_scores(pack: Pack, frameworks: set[str], answers: dict[str, str]) -> dict[str, Score]:
    return {f.id: _score([c for c in pack.controls if any(m.framework == f.id for m in c.maps)], answers)
            for f in pack.frameworks if f.id in frameworks}


def domain_scores(pack: Pack, frameworks: set[str], answers: dict[str, str]) -> dict[str, Score]:
    """Readiness per control area (governance, access, devices, ...), counting each control once, for the controls in scope only."""
    scoped = pack.controls_for(frameworks)
    return {d.id: _score([c for c in scoped if c.domain == d.id], answers) for d in pack.domains if any(c.domain == d.id for c in scoped)}


def overall_score(pack: Pack, frameworks: set[str], answers: dict[str, str]) -> Score:
    return _score(pack.controls_for(frameworks), answers)


def gap_list(pack: Pack, frameworks: set[str], answers: dict[str, str]) -> list[Gap]:
    """Not-yet-good controls, most important first: weight, then worse state, then id."""
    out = []
    for c in pack.controls_for(frameworks):
        a = answers.get(c.id)
        if a in ("yes", "na"):
            continue
        state = a if a in ("no", "partly") else "unanswered"
        fws = tuple(m.framework for m in c.maps if m.framework in frameworks)
        out.append(Gap(c.id, c.title, c.weight, state, fws))
    order = {"no": 0, "unanswered": 1, "partly": 2}
    return sorted(out, key=lambda g: (-g.weight, order[g.state], g.control_id))
