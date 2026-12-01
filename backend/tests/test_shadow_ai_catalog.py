"""The browser extension compiles its own copy of the site and rule lists. They must never drift from the backend's."""
import re
from pathlib import Path

from app.shadow_ai import catalog as C

TS = (Path(__file__).resolve().parents[2] / "extension" / "src" / "catalog.ts").read_text()


def test_sites_match():
    ts = {m.group(1): (m.group(2), re.findall(r'"([^"]+)"', m.group(3)))
          for m in re.finditer(r'(\w+): \{ name: "([^"]+)", hosts: \[([^\]]*)\] \}', TS)}
    assert ts == {k: (v["name"], v["hosts"]) for k, v in C.SITES.items()}


def test_rules_match():
    ts = {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r'(\w+): \{ label: "([^"]+)", severity: "(\w+)" \}', TS)}
    assert ts == {k: tuple(v) for k, v in C.RULES.items()}


def test_actions_and_usage_marker_match():
    assert re.search(r'SITE_USE = "%s"' % C.SITE_USE, TS)
    assert tuple(re.findall(r'"(\w+)"', re.search(r"ACTIONS_CONFIG = \[(.*?)\]", TS).group(1))) == C.ACTIONS_CONFIG
    assert tuple(re.findall(r'"(\w+)"', re.search(r"ACTIONS_EVENT = \[(.*?)\]", TS).group(1))) == C.ACTIONS_EVENT
