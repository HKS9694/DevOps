"""The advisory risk score (0 to 100, higher is better). Not a certification and not a guarantee.

Formula, deliberately simple so it can be explained to a customer:
  each ACTIVE finding (open or acknowledged) costs points by severity: critical 25, high 12, medium 4, low 1;
  one module can cost at most 40 points, so a single noisy module cannot hide the others;
  score = 100 minus the total cost, never below 0.
Fixed and ignored (accepted risk) findings cost nothing. History is kept so a trend can be shown.
"""
import json
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.security_core.findings import ACTIVE, MODULES, SEVERITIES

WEIGHTS = {"critical": 25, "high": 12, "medium": 4, "low": 1}
MODULE_CAP = 40
FORMULA = ("100 minus points per open finding (critical 25, high 12, medium 4, low 1), at most 40 points per module, "
           "never below 0. Fixed and ignored findings cost nothing.")


@dataclass
class Score:
    score: int
    breakdown: dict[str, dict] = field(default_factory=dict)


def compute(db: Session, tenant_id: int) -> Score:
    counts: dict[str, dict[str, int]] = {}
    for module, severity in db.execute(select(m.SecurityFinding.module, m.SecurityFinding.severity).where(
            m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.status.in_(ACTIVE))):
        counts.setdefault(module, {s: 0 for s in SEVERITIES})[severity] += 1
    breakdown, total = {}, 0
    for module in MODULES:
        by = counts.get(module)
        if by is None:
            continue
        points = min(MODULE_CAP, sum(WEIGHTS[s] * n for s, n in by.items()))
        total += points
        breakdown[module] = {"open": sum(by.values()), "points": points, "by_severity": by}
    return Score(max(0, 100 - total), breakdown)


def record(db: Session, tenant_id: int) -> m.RiskScore:
    """Computes and stores a history entry."""
    s = compute(db, tenant_id)
    row = m.RiskScore(tenant_id=tenant_id, score=s.score, breakdown=json.dumps(s.breakdown))
    db.add(row)
    db.flush()
    return row
