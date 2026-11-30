import importlib.util
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_migrations", ROOT / "infra/scripts/check_migrations.py")
cm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cm)


def mig(tmp_path, body, name="0099_x.py", marker=""):
    p = tmp_path / name
    p.write_text("import sqlalchemy as sa\nfrom alembic import op\n" + marker + textwrap.dedent(body))
    return p


def test_every_migration_in_the_repository_is_backward_compatible():
    assert cm.main([str(ROOT / "backend/migrations/versions")]) == 0


@pytest.mark.parametrize("stmt", [
    "op.drop_column('users', 'name')", "op.drop_table('tickets')", "op.rename_table('a', 'b')", "op.drop_constraint('uq', 'users')",
    "op.execute('DELETE FROM users')", "op.alter_column('users', 'name', type_=sa.Text())", "op.alter_column('users', 'name', new_column_name='n')",
    "op.alter_column('users', 'name', nullable=False)",
    "op.add_column('users', sa.Column('x', sa.String(), nullable=False))",
])
def test_destructive_or_old_release_breaking_changes_are_flagged(tmp_path, stmt):
    mig(tmp_path, f"def upgrade():\n    {stmt}\n\ndef downgrade():\n    pass\n")
    assert cm.main([str(tmp_path)]) == 1


@pytest.mark.parametrize("stmt", [
    "op.add_column('users', sa.Column('x', sa.String(), nullable=True))",
    "op.add_column('users', sa.Column('x', sa.Boolean(), server_default=sa.false(), nullable=False))",
    "op.create_table('t', sa.Column('id', sa.Integer(), nullable=False))",
    "op.create_index('ix', 't', ['id'])",
    "op.alter_column('users', 'name', nullable=True)",
])
def test_additive_changes_pass(tmp_path, stmt):
    mig(tmp_path, f"def upgrade():\n    {stmt}\n\ndef downgrade():\n    pass\n")
    assert cm.main([str(tmp_path)]) == 0


def test_downgrade_is_ignored_because_we_roll_back_by_redeploying(tmp_path):
    mig(tmp_path, "def upgrade():\n    op.create_table('t')\n\ndef downgrade():\n    op.drop_table('t')\n    op.drop_column('t', 'c')\n")
    assert cm.main([str(tmp_path)]) == 0


def test_a_reviewed_destructive_change_needs_a_reason(tmp_path):
    body = "def upgrade():\n    op.drop_column('users', 'legacy')\n"
    mig(tmp_path, body, marker="# destructive-ok: column unused since release 2026-11, verified in review\n")
    assert cm.main([str(tmp_path)]) == 0
    other = tmp_path / "b"
    other.mkdir()
    mig(other, body, marker="# destructive-ok:\n")                       # a marker with no reason does not count
    assert cm.main([str(other)]) == 1
