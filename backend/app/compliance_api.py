"""Readiness module, tenant side: profile (which frameworks apply), assessments, answers, score and gaps.
Tenant admin + module switched on (by us, admin token) for everything; every query filters by tenant.
Readiness guidance, not legal advice and not a certification."""
import hashlib
import os
import re
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.auth import current_user
from app.compliance import auto
from app.compliance import evidence as ev
from app.compliance.questionnaire import Pack, control_hash, load_pack
from app.compliance.report import build_pdf
from app.compliance.scoring import domain_scores, framework_scores, gap_list, overall_score
from app.deps import (
    get_db,
    get_evidence_store,
    get_provider_factory,
    get_virus_scanner,
    require_admin_token,
)
from app.integrations import ProviderFactory
from app.redaction import redact_secrets
from app.security_core.plans import module_enabled
from app.services import audit

router = APIRouter(prefix="/compliance")
admin_router = APIRouter(prefix="/admin/tenants/{tenant_id}/compliance", dependencies=[Depends(require_admin_token)])
REGION_RE = re.compile(r"^[A-Z]{2}(-[A-Z0-9]{1,3})?$")


def compliance_admin(user: m.User = Depends(current_user), db: Session = Depends(get_db)) -> m.User:
    if not user.is_admin:
        raise HTTPException(403, "tenant admin required")
    if not module_enabled(db.get(m.Tenant, user.tenant_id), "compliance"):
        raise HTTPException(403, "the readiness module is not enabled for this company")
    return user


class EnabledIn(BaseModel):
    enabled: bool


@admin_router.put("")
def set_enabled(tenant_id: int, body: EnabledIn, db: Session = Depends(get_db)):
    t = db.get(m.Tenant, tenant_id)
    if not t:
        raise HTTPException(404, "tenant not found")
    if t.compliance_enabled != body.enabled:
        t.compliance_enabled = body.enabled
        audit(db, tenant_id, "admin", "tenant.compliance_enabled" if body.enabled else "tenant.compliance_disabled",
              "tenant", tenant_id)
        db.commit()
    return {"tenant_id": tenant_id, "compliance_enabled": t.compliance_enabled}


def _fw_list(csv: str, pack: Pack) -> list[str]:
    return [f for f in csv.split(",") if pack.framework(f)]


def _check_frameworks(frameworks: list[str], pack: Pack) -> list[str]:
    ids = list(dict.fromkeys(frameworks))
    if not ids or any(pack.framework(f) is None for f in ids):
        raise HTTPException(422, "choose at least one known framework")
    return ids


# ---------------------------------------------------------------- content and profile
@router.get("/pack")
def get_pack(user: m.User = Depends(compliance_admin)):
    p = load_pack()
    return {"id": p.id, "version": p.version, "effective": p.effective, "disclaimer": p.disclaimer,
            "frameworks": [f.model_dump() for f in p.frameworks], "domains": [d.model_dump() for d in p.domains]}


class ProfileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    frameworks: list[str] = Field(max_length=10)
    home_region: str = ""


@router.get("/profile")
def get_profile(user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    t = db.get(m.Tenant, user.tenant_id)
    return {"frameworks": _fw_list(t.compliance_frameworks, load_pack()), "home_region": t.home_region}


@router.put("/profile")
def put_profile(body: ProfileIn, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    pack = load_pack()
    ids = _check_frameworks(body.frameworks, pack)
    region = body.home_region.strip().upper()
    if region and not REGION_RE.match(region):
        raise HTTPException(422, "home region must be a country code such as IN, GB or US")
    t = db.get(m.Tenant, user.tenant_id)
    t.compliance_frameworks, t.home_region = ",".join(ids), region
    audit(db, user.tenant_id, user.email, "compliance.profile_changed", "tenant", t.id, ",".join(ids) + (f" {region}" if region else ""))
    db.commit()
    return {"frameworks": ids, "home_region": region}


# ---------------------------------------------------------------- assessments
def _mine(db: Session, user: m.User, assessment_id: int) -> m.Assessment:
    a = db.scalar(select(m.Assessment).where(m.Assessment.id == assessment_id, m.Assessment.tenant_id == user.tenant_id))
    if not a:
        raise HTTPException(404, "assessment not found")
    return a


def _answers(db: Session, a: m.Assessment) -> dict[str, m.AssessmentAnswer]:
    return {x.control_id: x for x in db.scalars(select(m.AssessmentAnswer).where(
        m.AssessmentAnswer.assessment_id == a.id, m.AssessmentAnswer.tenant_id == a.tenant_id))}


def _valid_values(pack: Pack, rows: dict[str, m.AssessmentAnswer]) -> dict[str, str]:
    """Only answers that still match the question as it is in the current content count."""
    out = {}
    for cid, r in rows.items():
        c = pack.control(cid)
        if c and control_hash(c) == r.control_hash:
            out[cid] = r.value
    return out


def _summary(pack: Pack, a: m.Assessment, rows) -> dict:
    fws = set(_fw_list(a.frameworks, pack))
    return {"id": a.id, "pack_version": a.pack_version, "frameworks": sorted(fws), "status": a.status,
            "created_at": a.created_at.isoformat(), "updated_at": a.updated_at.isoformat(),
            "overall_percent": overall_score(pack, fws, _valid_values(pack, rows)).percent}


class NewAssessmentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    frameworks: list[str] | None = None
    copy_from: int | None = None


@router.get("/assessments")
def list_assessments(user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    pack = load_pack()
    rows = db.scalars(select(m.Assessment).where(m.Assessment.tenant_id == user.tenant_id)
                      .order_by(m.Assessment.id.desc()).limit(50)).all()
    return [_summary(pack, a, _answers(db, a)) for a in rows]


@router.post("/assessments", status_code=201)
def create_assessment(body: NewAssessmentIn, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    pack = load_pack()
    src = _mine(db, user, body.copy_from) if body.copy_from is not None else None
    t = db.get(m.Tenant, user.tenant_id)
    chosen = body.frameworks if body.frameworks is not None else (
        _fw_list(src.frameworks, pack) if src else _fw_list(t.compliance_frameworks, pack))
    ids = _check_frameworks(chosen, pack)
    a = m.Assessment(tenant_id=user.tenant_id, pack_id=pack.id, pack_version=pack.version, frameworks=",".join(ids),
                     created_by=user.email)
    db.add(a)
    db.flush()
    kept = 0
    if src:
        old = _answers(db, src)
        allowed = {c.id for c in pack.controls_for(set(ids))}
        for cid in carry_over_ids(pack, old):
            if cid in allowed:
                r = old[cid]
                db.add(m.AssessmentAnswer(tenant_id=user.tenant_id, assessment_id=a.id, control_id=cid, control_hash=r.control_hash,
                                          value=r.value, notes=r.notes, source=r.source, source_detail=r.source_detail,
                                          updated_by=r.updated_by))
                kept += 1
    audit(db, user.tenant_id, user.email, "compliance.assessment_created", "assessment", a.id,
          f"{pack.version} {a.frameworks}" + (f" copied {kept} answers from #{src.id}" if src else ""))
    db.commit()
    return _summary(pack, a, _answers(db, a))


def carry_over_ids(pack: Pack, rows: dict[str, m.AssessmentAnswer]) -> list[str]:
    """Answers whose question is unchanged in the current content (same rule as the engine's carry_over)."""
    return [cid for cid, r in rows.items() if (c := pack.control(cid)) and control_hash(c) == r.control_hash]


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    pack = load_pack()
    a = _mine(db, user, assessment_id)
    rows = _answers(db, a)
    fws = set(_fw_list(a.frameworks, pack))
    valid = _valid_values(pack, rows)
    files: dict[str, list] = defaultdict(list)
    for f in db.scalars(select(m.EvidenceFile).where(m.EvidenceFile.assessment_id == a.id,
                                                     m.EvidenceFile.tenant_id == a.tenant_id).order_by(m.EvidenceFile.id)):
        files[f.control_id].append(_file_out(f))
    by_domain: dict[str, list] = defaultdict(list)
    for c in pack.controls_for(fws):
        r = rows.get(c.id)
        stale = bool(r and c.id not in valid)
        by_domain[c.domain].append({
            "id": c.id, "title": c.title, "question": c.question, "why": c.why, "how": c.how, "weight": c.weight,
            "evidence_hint": c.evidence_hint, "auto_source": c.auto_source, "review_needed": c.review_needed,
            "frameworks": [{"id": x.framework, "ref": x.ref} for x in c.maps if x.framework in fws],
            "answer": None if (r is None or stale) else {"value": r.value, "notes": r.notes, "source": r.source,
                                                         "source_detail": r.source_detail, "updated_by": r.updated_by,
                                                         "updated_at": r.updated_at.isoformat()},
            "needs_review": stale, "evidence": files.get(c.id, [])})
    scores = framework_scores(pack, fws, valid)
    dscores = domain_scores(pack, fws, valid)
    return {
        **_summary(pack, a, rows), "disclaimer": pack.disclaimer,
        "outdated": a.pack_version != pack.version,
        "frameworks_info": [{**f.model_dump(), "score": vars(scores[f.id])} for f in pack.frameworks if f.id in fws],
        "overall": vars(overall_score(pack, fws, valid)),
        "domains": [{"id": d.id, "title": d.title, "score": vars(dscores[d.id]), "controls": by_domain[d.id]} for d in pack.domains if by_domain[d.id]],
        "gaps": [{"control_id": g.control_id, "title": g.title, "weight": g.weight, "state": g.state,
                  "frameworks": list(g.frameworks), "how": pack.control(g.control_id).how} for g in gap_list(pack, fws, valid)],
    }


class AnswerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str
    notes: str = Field(default="", max_length=1000)


def set_answer(db: Session, a: m.Assessment, control_id: str, value: str, notes: str, actor: str,
               source: str = "manual", source_detail: str = "") -> None:
    pack = load_pack()
    c = pack.control(control_id)
    if c is None or not any(x.framework in _fw_list(a.frameworks, pack) for x in c.maps):
        raise HTTPException(404, "control not found")
    if value not in ("yes", "partly", "no", "na"):
        raise HTTPException(422, "answer must be yes, partly, no or na")
    notes = redact_secrets(notes.strip())
    if value == "na" and not notes:
        raise HTTPException(422, "say why this does not apply")
    row = db.scalar(select(m.AssessmentAnswer).where(m.AssessmentAnswer.assessment_id == a.id,
                                                     m.AssessmentAnswer.control_id == control_id))
    before = row.value if row and row.control_hash == control_hash(c) else "unanswered"
    if row is None:
        row = m.AssessmentAnswer(tenant_id=a.tenant_id, assessment_id=a.id, control_id=control_id)
        db.add(row)
    row.control_hash, row.value, row.notes = control_hash(c), value, notes
    row.source, row.source_detail, row.updated_by, row.updated_at = source, source_detail[:200], actor, m.now()
    a.updated_at = m.now()
    audit(db, a.tenant_id, actor, "compliance.answer_set", "assessment", a.id, f"{control_id} {before}->{value} ({source})")


@router.put("/assessments/{assessment_id}/answers/{control_id}")
def put_answer(assessment_id: int, control_id: str, body: AnswerIn, user: m.User = Depends(compliance_admin),
               db: Session = Depends(get_db)):
    a = _mine(db, user, assessment_id)
    if a.status != "open":
        raise HTTPException(409, "this assessment is archived")
    set_answer(db, a, control_id, body.value, body.notes, user.email)
    db.commit()
    return get_assessment(assessment_id, user, db)


@router.delete("/assessments/{assessment_id}/answers/{control_id}")
def clear_answer(assessment_id: int, control_id: str, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    a = _mine(db, user, assessment_id)
    if a.status != "open":
        raise HTTPException(409, "this assessment is archived")
    row = db.scalar(select(m.AssessmentAnswer).where(m.AssessmentAnswer.assessment_id == a.id,
                                                     m.AssessmentAnswer.control_id == control_id))
    if row is None:
        raise HTTPException(404, "no answer")
    audit(db, a.tenant_id, user.email, "compliance.answer_cleared", "assessment", a.id, f"{control_id} {row.value}")
    db.delete(row)
    a.updated_at = m.now()
    db.commit()
    return {"cleared": True}


@router.post("/assessments/{assessment_id}/archive")
def archive(assessment_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    a = _mine(db, user, assessment_id)
    if a.status != "archived":
        a.status = "archived"
        audit(db, a.tenant_id, user.email, "compliance.assessment_archived", "assessment", a.id)
        db.commit()
    return {"status": a.status}


# ---------------------------------------------------------------- evidence
MAX_FILES_PER_CONTROL = 10
EVIDENCE_ERRORS = {"too_large": (413, "file is too large"), "unsupported_type": (415, "only PDF, PNG, JPEG, DOCX, XLSX and plain text files are accepted"),
                   "empty": (422, "the file is empty"), "unsafe": (422, "the file was rejected")}


def tenant_cap() -> int:
    try:
        return int(float(os.environ.get("COMPLIANCE_TENANT_MAX_MB", "500")) * 1024 * 1024)
    except ValueError:
        return 500 * 1024 * 1024


def _file_out(f: m.EvidenceFile) -> dict:
    return {"id": f.id, "control_id": f.control_id, "name": f.display_name, "type": f.detected_type, "size_bytes": f.size_bytes,
            "uploaded_by": f.uploaded_by, "uploaded_at": f.uploaded_at.isoformat()}


async def read_body(request: Request) -> bytes:
    """The raw request body, refusing anything over the upload limit without buffering it all."""
    limit = ev.max_bytes()
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, "file is too large")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, "file is too large")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/assessments/{assessment_id}/evidence/{control_id}", status_code=201)
def upload_evidence(assessment_id: int, control_id: str, filename: str = "", data: bytes = Depends(read_body),
                    user: m.User = Depends(compliance_admin), db: Session = Depends(get_db),
                    store: ev.ObjectStore | None = Depends(get_evidence_store),
                    scanner: ev.VirusScanner | None = Depends(get_virus_scanner)):
    """Raw file bytes in the body, the original name in ?filename=. Stored only after a clean scan."""
    if store is None or scanner is None:
        raise HTTPException(503, "evidence upload is not available")
    a = _mine(db, user, assessment_id)
    if a.status != "open":
        raise HTTPException(409, "this assessment is archived")
    pack = load_pack()
    c = pack.control(control_id)
    if c is None or not any(x.framework in _fw_list(a.frameworks, pack) for x in c.maps):
        raise HTTPException(404, "control not found")
    existing = db.scalars(select(m.EvidenceFile).where(m.EvidenceFile.tenant_id == user.tenant_id)).all()
    if sum(1 for f in existing if f.assessment_id == a.id and f.control_id == control_id) >= MAX_FILES_PER_CONTROL:
        raise HTTPException(409, "too many files for this control")
    if sum(f.size_bytes for f in existing) + len(data) > tenant_cap():
        raise HTTPException(413, "storage limit reached")
    try:
        kind = ev.detect_type(data)
    except ev.EvidenceError as e:
        raise HTTPException(*EVIDENCE_ERRORS[e.kind]) from None
    try:
        clean = scanner.scan(data)
    except ev.ScanUnavailable:
        raise HTTPException(503, "virus scanning is not available, so the file was not stored") from None
    if not clean:
        audit(db, user.tenant_id, user.email, "compliance.evidence_rejected", "assessment", a.id, f"{control_id} virus_scan")
        db.commit()
        raise HTTPException(422, "the file was rejected by the virus scan")
    key = ev.new_key(user.tenant_id)
    try:
        store.put(key, data)
    except ev.StoreError:
        raise HTTPException(503, "storage is not available") from None
    f = m.EvidenceFile(tenant_id=user.tenant_id, assessment_id=a.id, control_id=control_id, object_key=key,
                       display_name=ev.display_name(filename, kind), detected_type=kind, size_bytes=len(data),
                       sha256=hashlib.sha256(data).hexdigest(), uploaded_by=user.email)
    try:
        db.add(f)
        db.flush()
        audit(db, user.tenant_id, user.email, "compliance.evidence_uploaded", "evidence", f.id,
              f"{control_id} {kind} {len(data)} bytes")
        db.commit()
    except Exception:
        db.rollback()
        try:
            store.delete(key)
        except ev.StoreError:
            pass
        raise
    return _file_out(f)


def _file(db: Session, user: m.User, file_id: int) -> m.EvidenceFile:
    f = db.scalar(select(m.EvidenceFile).where(m.EvidenceFile.id == file_id, m.EvidenceFile.tenant_id == user.tenant_id))
    if not f:
        raise HTTPException(404, "file not found")
    return f


@router.get("/assessments/{assessment_id}/evidence")
def list_evidence(assessment_id: int, control_id: str | None = None, user: m.User = Depends(compliance_admin),
                  db: Session = Depends(get_db)):
    a = _mine(db, user, assessment_id)
    q = select(m.EvidenceFile).where(m.EvidenceFile.assessment_id == a.id, m.EvidenceFile.tenant_id == user.tenant_id)
    if control_id:
        q = q.where(m.EvidenceFile.control_id == control_id)
    return [_file_out(f) for f in db.scalars(q.order_by(m.EvidenceFile.id))]


@router.get("/evidence/{file_id}")
def download_evidence(file_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db),
                      store: ev.ObjectStore | None = Depends(get_evidence_store)):
    f = _file(db, user, file_id)
    if store is None:
        raise HTTPException(503, "evidence storage is not available")
    try:
        data = store.get(f.object_key)
    except ev.StoreError:
        raise HTTPException(503, "storage is not available") from None
    return Response(data, media_type=ev.TYPES[f.detected_type][1], headers={
        "Content-Disposition": f'attachment; filename="{f.display_name}"', "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox"})


@router.delete("/evidence/{file_id}")
def delete_evidence(file_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db),
                    store: ev.ObjectStore | None = Depends(get_evidence_store)):
    f = _file(db, user, file_id)
    if db.get(m.Assessment, f.assessment_id).status != "open":
        raise HTTPException(409, "this assessment is archived")
    if store is None:
        raise HTTPException(503, "evidence storage is not available")
    try:
        store.delete(f.object_key)
    except ev.StoreError:
        raise HTTPException(503, "storage is not available") from None     # keep the row: the file still exists
    audit(db, user.tenant_id, user.email, "compliance.evidence_deleted", "evidence", f.id, f"{f.control_id} {f.detected_type}")
    db.delete(f)
    db.commit()
    return {"deleted": True}


# ---------------------------------------------------------------- auto-evidence
def _sug_out(x: auto.Suggestion) -> dict:
    return {"control_id": x.control_id, "source": x.source, "suggested": x.value, "detail": x.detail,
            "available": x.value is not None, "reason": x.reason}


def _auto_controls(pack: Pack, a: m.Assessment, only: list[str] | None = None):
    fws = set(_fw_list(a.frameworks, pack))
    return [c for c in pack.controls_for(fws) if c.auto_source and (only is None or c.id in only)]


@router.post("/assessments/{assessment_id}/auto-suggest")
def auto_suggest(assessment_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db),
                 provider_for: ProviderFactory = Depends(get_provider_factory)):
    """Looks (read-only) at what we can already see and proposes answers. Writes nothing."""
    a = _mine(db, user, assessment_id)
    return {"suggestions": [_sug_out(x) for x in auto.suggest(db, user.tenant_id, _auto_controls(load_pack(), a), provider_for)]}


class ApplyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    control_ids: list[str] = Field(min_length=1, max_length=20)


@router.post("/assessments/{assessment_id}/auto-apply")
def auto_apply(assessment_id: int, body: ApplyIn, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db),
               provider_for: ProviderFactory = Depends(get_provider_factory)):
    """Accepts suggestions for the listed controls. The values are recomputed here: the client only
    says which controls, never what the answer is."""
    a = _mine(db, user, assessment_id)
    if a.status != "open":
        raise HTTPException(409, "this assessment is archived")
    ctrls = _auto_controls(load_pack(), a, body.control_ids)
    if {c.id for c in ctrls} != set(body.control_ids):
        raise HTTPException(422, "some controls have no automatic source")
    applied, skipped = [], []
    for x in auto.suggest(db, user.tenant_id, ctrls, provider_for):
        if x.value is None:
            skipped.append({"control_id": x.control_id, "reason": x.reason})
            continue
        row = db.scalar(select(m.AssessmentAnswer).where(m.AssessmentAnswer.assessment_id == a.id,
                                                         m.AssessmentAnswer.control_id == x.control_id))
        set_answer(db, a, x.control_id, x.value, row.notes if row else "", user.email, source="auto", source_detail=x.detail)
        applied.append(x.control_id)
    db.commit()
    return {"applied": applied, "skipped": skipped, "assessment": get_assessment(assessment_id, user, db)}


# ---------------------------------------------------------------- report
@router.get("/assessments/{assessment_id}/report")
def report(assessment_id: int, user: m.User = Depends(compliance_admin), db: Session = Depends(get_db)):
    """A PDF of this assessment, generated on request and not stored. Evidence is listed by name only."""
    view = get_assessment(assessment_id, user, db)
    pdf = build_pdf(view, db.get(m.Tenant, user.tenant_id).name, m.now().strftime("%Y-%m-%d"))
    audit(db, user.tenant_id, user.email, "compliance.report_exported", "assessment", assessment_id, f"{len(pdf)} bytes")
    db.commit()
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="readiness-report-{assessment_id}.pdf"',
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})
