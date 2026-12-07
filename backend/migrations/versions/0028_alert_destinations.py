"""alert destinations (ticketing tools, chat channels, webhooks) and their delivery outbox

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-07 10:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0028'
down_revision: Union[str, Sequence[str], None] = '0027'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'alert_destinations',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('kind', sa.String(12), nullable=False),
        sa.Column('name', sa.String(80), nullable=False),
        sa.Column('public_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('secret_enc', sa.Text(), nullable=False, server_default=''),
        sa.Column('min_severity', sa.String(8), nullable=False, server_default='high'),
        sa.Column('modules', sa.String(200), nullable=False, server_default=''),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('last_ok_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.String(40), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_alert_destinations_tenant_id', 'alert_destinations', ['tenant_id'])
    op.create_table(
        'alert_deliveries',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('destination_id', sa.Integer(), sa.ForeignKey('alert_destinations.id'), nullable=False),
        sa.Column('finding_id', sa.Integer(), sa.ForeignKey('security_findings.id'), nullable=True),
        sa.Column('mode', sa.String(8), nullable=False, server_default='instant'),
        sa.Column('status', sa.String(8), nullable=False, server_default='queued'),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('external_ref', sa.String(80), nullable=True),
        sa.Column('reason', sa.String(40), nullable=True),
        sa.Column('next_try_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_alert_deliveries_tenant_id', 'alert_deliveries', ['tenant_id'])
    op.create_index('ix_alert_deliveries_destination_id', 'alert_deliveries', ['destination_id'])
    op.create_index('ix_alertdel_status', 'alert_deliveries', ['status', 'id'])


def downgrade() -> None:
    op.drop_table('alert_deliveries')  # destructive-ok: drops only the table added by this revision
    op.drop_table('alert_destinations')  # destructive-ok: drops only the table added by this revision
