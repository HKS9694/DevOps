"""scan schedules, tenant time zone, provider columns

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-02 09:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0024'
down_revision: Union[str, Sequence[str], None] = '0023'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tenants', sa.Column('timezone', sa.String(length=64), server_default='UTC', nullable=False))
    op.add_column('watchdog_scans', sa.Column('provider', sa.String(length=10), server_default='aws', nullable=False))
    op.add_column('watchdog_scans', sa.Column('kind', sa.String(length=8), server_default='all', nullable=False))
    op.add_column('watchdog_findings', sa.Column('provider', sa.String(length=10), server_default='aws', nullable=False))
    op.add_column('watchdog_findings', sa.Column('account_ref', sa.String(length=64), server_default='', nullable=False))
    op.add_column('watchdog_findings', sa.Column('currency', sa.String(length=3), server_default='USD', nullable=False))
    op.create_table(
        'scan_schedules',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('tenant_id', sa.Integer(), nullable=False),
        sa.Column('kind', sa.String(length=8), nullable=False),
        sa.Column('frequency', sa.String(length=8), nullable=False),
        sa.Column('times', sa.String(length=60), nullable=False),
        sa.Column('weekdays', sa.String(length=20), server_default='', nullable=False),
        sa.Column('month_rule', sa.String(length=14), server_default='', nullable=False),
        sa.Column('interval_hours', sa.Integer(), nullable=True),
        sa.Column('enabled', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_status', sa.String(length=40), nullable=True),
        sa.Column('updated_by', sa.String(length=320), server_default='system', nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'kind'),
    )
    op.create_index(op.f('ix_scan_schedules_tenant_id'), 'scan_schedules', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_scan_schedules_next_run_at'), 'scan_schedules', ['next_run_at'], unique=False)
    op.create_table(
        'scan_schedule_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('tenant_id', sa.Integer(), nullable=False),
        sa.Column('schedule_id', sa.Integer(), nullable=False),
        sa.Column('kind', sa.String(length=8), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=8), nullable=False),
        sa.Column('reason', sa.String(length=40), nullable=True),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.ForeignKeyConstraint(['schedule_id'], ['scan_schedules.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_scan_schedule_runs_tenant_id'), 'scan_schedule_runs', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_scan_schedule_runs_schedule_id'), 'scan_schedule_runs', ['schedule_id'], unique=False)
    op.create_index(op.f('ix_scan_schedule_runs_at'), 'scan_schedule_runs', ['at'], unique=False)
    # Nobody loses their daily scan: every company that already has an AWS connection gets the same daily 03:00
    # schedule the old scheduled job gave them (security and cost), in UTC until the administrator sets a zone.
    # next_run_at stays empty; the tick job fills it in on its first run.
    for kind in ('security', 'cost'):
        op.execute(sa.text(
            "INSERT INTO scan_schedules (tenant_id, kind, frequency, times, weekdays, month_rule, enabled, updated_by, created_at) "
            "SELECT tenant_id, :kind, 'daily', '03:00', '', '', :on, 'system', CURRENT_TIMESTAMP FROM aws_connections"
        ).bindparams(kind=kind, on=True))  # destructive-ok: inserts default schedules, deletes nothing


def downgrade() -> None:
    op.drop_index(op.f('ix_scan_schedule_runs_at'), table_name='scan_schedule_runs')
    op.drop_index(op.f('ix_scan_schedule_runs_schedule_id'), table_name='scan_schedule_runs')
    op.drop_index(op.f('ix_scan_schedule_runs_tenant_id'), table_name='scan_schedule_runs')
    op.drop_table('scan_schedule_runs')
    op.drop_index(op.f('ix_scan_schedules_next_run_at'), table_name='scan_schedules')
    op.drop_index(op.f('ix_scan_schedules_tenant_id'), table_name='scan_schedules')
    op.drop_table('scan_schedules')
    op.drop_column('watchdog_findings', 'currency')
    op.drop_column('watchdog_findings', 'account_ref')
    op.drop_column('watchdog_findings', 'provider')
    op.drop_column('watchdog_scans', 'kind')
    op.drop_column('watchdog_scans', 'provider')
    op.drop_column('tenants', 'timezone')
