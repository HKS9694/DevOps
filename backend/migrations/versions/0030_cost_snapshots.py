"""cost snapshots: the expected monthly cost of what was running at each cost scan

Revision ID: 0030
Revises: 0029
Create Date: 2026-12-07 16:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0030'
down_revision: Union[str, Sequence[str], None] = '0029'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'cost_snapshots',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('provider', sa.String(8), nullable=False),
        sa.Column('account_ref', sa.String(80), nullable=False, server_default=''),
        sa.Column('scan_id', sa.Integer(), nullable=True),
        sa.Column('taken_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('currency', sa.String(3), nullable=False, server_default='USD'),
        sa.Column('estimate_total', sa.Float(), nullable=False, server_default='0'),
        sa.Column('unknown_lines', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('last_month', sa.Float(), nullable=True),
        sa.Column('forecast', sa.Float(), nullable=True),
        sa.Column('price_date', sa.String(10), nullable=False, server_default=''),
        sa.Column('reason', sa.String(200), nullable=True),
    )
    op.create_index('ix_cost_snapshots_tenant_id', 'cost_snapshots', ['tenant_id'])
    op.create_index('ix_costsnap_tenant', 'cost_snapshots', ['tenant_id', 'provider', 'account_ref', 'id'])
    op.create_table(
        'cost_lines',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('snapshot_id', sa.Integer(), sa.ForeignKey('cost_snapshots.id'), nullable=False),
        sa.Column('service', sa.String(60), nullable=False),
        sa.Column('region', sa.String(24), nullable=False, server_default=''),
        sa.Column('count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('monthly_usd', sa.Float(), nullable=True),
        sa.Column('basis', sa.String(200), nullable=False, server_default=''),
        sa.Column('items', sa.String(400), nullable=False, server_default=''),
    )
    op.create_index('ix_cost_lines_tenant_id', 'cost_lines', ['tenant_id'])
    op.create_index('ix_cost_lines_snapshot_id', 'cost_lines', ['snapshot_id'])


def downgrade() -> None:
    op.drop_table('cost_lines')  # destructive-ok: drops only the table added by this revision
    op.drop_table('cost_snapshots')  # destructive-ok: drops only the table added by this revision
