#!/usr/bin/env python3
"""Fails if a database migration's upgrade() does something that would break the PREVIOUS release,
which is still running while a deploy rolls out and is what we roll back to.

Safe pattern: expand (add nullable columns, new tables, new indexes), deploy, and only later contract
(drop or rename) in a separate release. A deliberate destructive change needs a line
    # destructive-ok: <reason a reviewer can check>
anywhere in that migration file. down() is ignored: we roll back by redeploying, not by downgrading.

Usage: check_migrations.py [migrations_dir ...]   (default: backend/migrations/versions)
"""
import ast
import sys
from pathlib import Path

ALWAYS = {"drop_column", "drop_table", "rename_table", "drop_constraint", "execute"}
MARKER = "# destructive-ok:"


def problems(path: Path) -> list[str]:
    src = path.read_text()
    if MARKER in src and src.split(MARKER, 1)[1].split("\n", 1)[0].strip():
        return []
    out = []
    for fn in (n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "upgrade"):
        for call in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
            f = call.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            kw = {k.arg: k.value for k in call.keywords if k.arg}
            if name in ALWAYS:
                out.append(f"{path.name}:{call.lineno}: {name}() in upgrade()")
            elif name == "alter_column" and ({"type_", "new_column_name"} & kw.keys() or (
                    isinstance(kw.get("nullable"), ast.Constant) and kw["nullable"].value is False)):
                out.append(f"{path.name}:{call.lineno}: alter_column() that changes type, name or makes a column NOT NULL")
            elif name == "add_column":
                col = next((a for a in call.args if isinstance(a, ast.Call)), None)
                ckw = {k.arg: k.value for k in col.keywords} if col is not None else {}
                not_null = isinstance(ckw.get("nullable"), ast.Constant) and ckw["nullable"].value is False
                if not_null and "server_default" not in ckw:
                    out.append(f"{path.name}:{call.lineno}: add_column() NOT NULL without a server_default (the old release cannot insert rows)")
    return out


def main(argv=None) -> int:
    dirs = [Path(a) for a in (argv if argv is not None else sys.argv[1:])] or [Path(__file__).resolve().parents[2] / "backend/migrations/versions"]
    found = [p for d in dirs for f in sorted(d.glob("*.py")) for p in problems(f)]
    for p in found:
        print(f"UNSAFE MIGRATION: {p}", file=sys.stderr)
    if found:
        print(f"Make it backward compatible, or add '{MARKER} <reason>' to the file.", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
