"""Static guards for the deployment files. They cannot prove an image builds (CI does that); they catch
the mistakes that are easy to make and expensive later: root containers, secrets in the image, COPY
sources that do not exist."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
# Dockerfile -> its build context directory
DOCKERFILES = {
    "backend/Dockerfile": "backend",
    "bots/slack/Dockerfile": "bots",
    "bots/teams/Dockerfile": "bots",
    "web/Dockerfile": "web",
    "infra/docker/scanner/Dockerfile": "infra/docker/scanner",
}
SECRETISH = re.compile(r"(SECRET|TOKEN|PASSWORD|API_?KEY|PRIVATE)", re.I)


def lines(path: str) -> list[str]:
    text = (ROOT / path).read_text().replace("\\\n", " ")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


@pytest.mark.parametrize("df", DOCKERFILES)
def test_runs_as_a_non_root_user(df):
    users = [ln.split(None, 1)[1] for ln in lines(df) if ln.upper().startswith("USER ")]
    assert users and users[-1] not in ("root", "0")


@pytest.mark.parametrize("df", DOCKERFILES)
def test_no_secrets_are_baked_in(df):
    for ln in lines(df):
        if ln.upper().startswith(("ARG ", "ENV ")):
            assert not SECRETISH.search(ln), ln


@pytest.mark.parametrize("df", DOCKERFILES)
def test_has_a_healthcheck_and_a_start_command(df):
    ls = lines(df)
    assert any(ln.upper().startswith("HEALTHCHECK") for ln in ls)
    assert any(ln.upper().startswith(("CMD ", "ENTRYPOINT ")) for ln in ls)


@pytest.mark.parametrize("df,ctx", DOCKERFILES.items())
def test_copy_sources_exist_in_the_build_context(df, ctx):
    for ln in lines(df):
        if ln.upper().startswith("COPY ") and "--from=" not in ln:
            parts = [p for p in ln.split()[1:] if not p.startswith("--")]
            for src in parts[:-1]:
                assert src == "." or list((ROOT / ctx).glob(src)), f"{df}: {src} not found in {ctx}/"


@pytest.mark.parametrize("df", DOCKERFILES)
def test_base_images_are_pinned_to_a_major_version(df):
    for ln in lines(df):
        if ln.upper().startswith("FROM "):
            image = ln.split()[1]
            assert ":" in image and not image.endswith(":latest"), ln


@pytest.mark.parametrize("ctx", ["backend", "bots", "web"])
def test_dockerignore_keeps_env_files_and_caches_out(ctx):
    text = (ROOT / ctx / ".dockerignore").read_text()
    assert ".env" in text and ("node_modules" in text or "__pycache__" in text)


def test_the_backend_image_excludes_tests():
    assert "COPY tests" not in (ROOT / "backend/Dockerfile").read_text()


@pytest.mark.parametrize("df,lock", [("backend/Dockerfile", "backend/requirements.lock"), ("bots/slack/Dockerfile", "bots/slack/requirements.lock"),
                                     ("bots/teams/Dockerfile", "bots/teams/requirements.lock")])
def test_python_images_install_hash_pinned_locks_only(df, lock):
    text = (ROOT / df).read_text()
    assert "--require-hashes" in text and "requirements.lock" in text and "requirements.txt" not in text
    body = (ROOT / lock).read_text()
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==", body, re.M)
    assert len(pins) >= 10 and body.count("--hash=sha256:") >= len(pins)
    assert not {p.lower() for p in pins} & {"pytest", "ruff"}                       # dev tools never ship


@pytest.mark.parametrize("folder", ["backend", "bots/slack", "bots/teams"])
def test_every_runtime_requirement_is_pinned_in_the_lock(folder):
    def names(path: Path) -> set[str]:
        out = set()
        for ln in path.read_text().splitlines():
            ln = ln.split("#")[0].strip()
            if ln.startswith("-r "):
                out |= names((path.parent / ln[3:]).resolve())
            elif ln:
                out.add(re.split(r"[<>=\[ ;]", ln, maxsplit=1)[0].lower().replace("_", "-"))
        return out
    wanted = names(ROOT / folder / "requirements.in")
    locked = {p.lower().replace("_", "-") for p in re.findall(r"^([A-Za-z0-9_.-]+)==", (ROOT / folder / "requirements.lock").read_text(), re.M)}
    assert wanted and wanted <= locked, wanted - locked
