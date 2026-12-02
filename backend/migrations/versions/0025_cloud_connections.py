"""cloud connections (Azure), provider and account in the findings key

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-02 12:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0025'
down_revision: Union[str, Sequence[str], None] = '0024'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OLD = ('tenant_id', 'check_id', 'resource', 'region')
NEW = ('tenant_id', 'provider', 'account_ref', 'check_id', 'resource', 'region')
PG_OLD_NAME = 'watchdog_findings_tenant_id_check_id_resource_region_key'
SQLITE_CONVENTION = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def upgrade() -> None:
    op.create_table(
        'cloud_connections',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('tenant_id', sa.Integer(), nullable=False),
        sa.Column('provider', sa.String(length=10), nullable=False),
        sa.Column('tenant_ref', sa.String(length=64), nullable=False),
        sa.Column('client_id', sa.String(length=64), server_default='', nullable=False),
        sa.Column('secret_enc', sa.Text(), nullable=False),
        sa.Column('account_refs', sa.String(length=400), server_default='', nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_checked_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'provider'),
    )
    op.create_index(op.f('ix_cloud_connections_tenant_id'), 'cloud_connections', ['tenant_id'], unique=False)
    # The findings key now includes the provider and the account, so two clouds (or two accounts) can never
    # collide or resolve each other's findings. Existing rows are AWS findings: give them their account id.
    # (migration 0024 already added provider, account_ref and currency to the findings; the old key is replaced, nothing is deleted.)
    bind = op.get_bind()
    if bind.dialect.name == 'sqlite':
        with op.batch_alter_table('watchdog_findings', naming_convention=SQLITE_CONVENTION) as b:
            b.drop_constraint('uq_watchdog_findings_tenant_id', type_='unique')
            b.create_unique_constraint('uq_watchdog_findings_key', list(NEW))
    else:
        op.drop_constraint(PG_OLD_NAME, 'watchdog_findings', type_='unique')
        op.create_unique_constraint('uq_watchdog_findings_key', 'watchdog_findings', list(NEW))
    op.execute(sa.text(  # destructive-ok: fills the new account_ref column of existing AWS findings, deletes nothing
        "UPDATE watchdog_findings SET account_ref = COALESCE((SELECT account_id FROM aws_connections "
        "WHERE aws_connections.tenant_id = watchdog_findings.tenant_id), '') WHERE account_ref = ''"))


def downgrade() -> None:
    bind = op.get_bind()
    # The old key cannot hold findings of other clouds or of a second account. Going back deliberately drops those
    # (the Azure feature does not exist in the older version) and keeps the oldest of any remaining duplicates.
    op.execute(sa.text("DELETE FROM watchdog_findings WHERE provider <> 'aws'"))  # destructive-ok: old schema has no other clouds
    op.execute(sa.text(  # destructive-ok: collapses duplicates the old unique key could not hold
        "DELETE FROM watchdog_findings WHERE id NOT IN (SELECT MIN(id) FROM watchdog_findings "
        "GROUP BY tenant_id, check_id, resource, region)"))
    if bind.dialect.name == 'sqlite':
        with op.batch_alter_table('watchdog_findings', naming_convention=SQLITE_CONVENTION) as b:
            b.drop_constraint('uq_watchdog_findings_key', type_='unique')
            b.create_unique_constraint('uq_watchdog_findings_tenant_id', list(OLD))      # the name upgrade() looks for
    else:
        op.drop_constraint('uq_watchdog_findings_key', 'watchdog_findings', type_='unique')
        op.create_unique_constraint(PG_OLD_NAME, 'watchdog_findings', list(OLD))
    op.drop_index(op.f('ix_cloud_connections_tenant_id'), table_name='cloud_connections')
    op.drop_table('cloud_connections')
