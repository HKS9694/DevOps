"""company status (active / suspended) and created_at

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-02 15:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0026'
down_revision: Union[str, Sequence[str], None] = '0025'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tenants', sa.Column('status', sa.String(length=10), server_default='active', nullable=False))
    op.add_column('tenants', sa.Column('suspended_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('tenants', sa.Column('suspended_reason', sa.String(length=200), nullable=True))
    op.add_column('tenants', sa.Column('created_at', sa.DateTime(timezone=True), nullable=True))
    # Existing companies get the migration date: the true sign-up date was never recorded.
    op.execute(sa.text("UPDATE tenants SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL"))  # destructive-ok: fills a new column, deletes nothing


def downgrade() -> None:
    op.drop_column('tenants', 'created_at')
    op.drop_column('tenants', 'suspended_reason')
    op.drop_column('tenants', 'suspended_at')
    op.drop_column('tenants', 'status')
