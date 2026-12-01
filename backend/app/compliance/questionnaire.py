"""The readiness questionnaire: a versioned content pack, validated at load time.

Content lives in JSON (app/compliance/content), never in code. One common control library maps to
several frameworks (EU/UK GDPR, US privacy and breach laws, India DPDP + CERT-In, a global security
baseline), so one answer and one piece of evidence count for every framework the control maps to.
Wording is ours (not copied from any standard); legal references are unverified placeholders and
everything marked review_needed must be checked by a lawyer in the relevant country before use.
This is readiness guidance, not legal advice and not a certification."""
import hashlib
import json
import re
from functools import cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

CONTENT_DIR = Path(__file__).parent / "content"
AUTO_SOURCES = {"mfa", "log_retention", "encryption", "runbook"}
ID_RE = r"^[a-z][a-z0-9_-]{1,40}$"
Answer = Literal["yes", "partly", "no", "na"]


class ContentError(Exception):
    """The content pack is invalid. Raised at load time so a bad file fails fast."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Framework(_Strict):
    id: str = Field(pattern=ID_RE)
    name: str = Field(min_length=3, max_length=120)
    region: str = Field(min_length=2, max_length=60)
    version: str = Field(min_length=3, max_length=200)
    review_needed: bool
    refs_unverified: bool
    parameters: dict[str, str | int | None] = {}


class Domain(_Strict):
    id: str = Field(pattern=ID_RE)
    title: str = Field(min_length=3, max_length=80)


class Mapping(_Strict):
    framework: str
    ref: str = Field(max_length=120)


class Control(_Strict):
    id: str = Field(pattern=ID_RE)
    domain: str
    weight: int = Field(ge=1, le=3)
    title: str = Field(min_length=5, max_length=120)
    question: str = Field(min_length=20, max_length=500)
    why: str = Field(min_length=10, max_length=400)
    how: str = Field(min_length=10, max_length=400)
    evidence_hint: str = Field(min_length=3, max_length=200)
    auto_source: str | None = None
    review_needed: bool
    maps: tuple[Mapping, ...] = Field(min_length=1)


class Pack(_Strict):
    id: str
    version: str = Field(pattern=r"^[0-9]{4}-[0-9]{2}-v[0-9]+$")
    effective: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    disclaimer: str
    frameworks: tuple[Framework, ...]
    domains: tuple[Domain, ...]
    controls: tuple[Control, ...]

    @model_validator(mode="after")
    def _consistent(self):
        fw = [f.id for f in self.frameworks]
        if len(set(fw)) != len(fw):
            raise ValueError("duplicate framework id")
        dom = [d.id for d in self.domains]
        if len(set(dom)) != len(dom):
            raise ValueError("duplicate domain id")
        ids = [c.id for c in self.controls]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate control id")
        for c in self.controls:
            if c.domain not in dom:
                raise ValueError(f"{c.id}: unknown domain")
            if c.auto_source is not None and c.auto_source not in AUTO_SOURCES:
                raise ValueError(f"{c.id}: unknown auto_source")
            seen = [m.framework for m in c.maps]
            if len(set(seen)) != len(seen) or any(f not in fw for f in seen):
                raise ValueError(f"{c.id}: bad framework mapping")
        for f in self.frameworks:
            if not any(m.framework == f.id for c in self.controls for m in c.maps):
                raise ValueError(f"framework {f.id} has no controls")
        if "legal advice" not in self.disclaimer.lower():
            raise ValueError("disclaimer must say this is not legal advice")
        return self

    def control(self, control_id: str) -> Control | None:
        return next((c for c in self.controls if c.id == control_id), None)

    def framework(self, fid: str) -> Framework | None:
        return next((f for f in self.frameworks if f.id == fid), None)

    def controls_for(self, frameworks: set[str]) -> list[Control]:
        return [c for c in self.controls if any(m.framework in frameworks for m in c.maps)]


def load_pack_from(directory: Path) -> Pack:
    """Merges manifest.json with the listed control files and validates the result."""
    try:
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        controls: list = []
        for name in manifest.pop("files"):
            if not re.fullmatch(r"[A-Za-z0-9_.-]+\.json", name):
                raise ContentError("unsafe file name in manifest")
            controls += json.loads((directory / name).read_text(encoding="utf-8"))["controls"]
        return Pack(**manifest, controls=controls)
    except (OSError, ValueError, KeyError, TypeError, ValidationError) as e:
        raise ContentError(f"invalid content pack: {type(e).__name__}") from None


@cache
def load_pack() -> Pack:
    return load_pack_from(CONTENT_DIR)


def control_hash(c: Control) -> str:
    """Identity of what is being asked. If the question or its weight changes, old answers do not
    silently carry over to the new version."""
    return hashlib.sha256(f"{c.id}|{c.weight}|{c.question}".encode()).hexdigest()[:16]


def carry_over(old: Pack, new: Pack, answers: dict[str, str]) -> dict[str, str]:
    """Answers from an assessment on `old` that are still valid on `new` (same control, same hash)."""
    out = {}
    for cid, value in answers.items():
        a, b = old.control(cid), new.control(cid)
        if a and b and control_hash(a) == control_hash(b):
            out[cid] = value
    return out
