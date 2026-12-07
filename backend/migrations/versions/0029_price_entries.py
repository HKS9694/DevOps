"""public price list for the cost estimate (filled monthly from the AWS Pricing API)

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-07 14:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0029'
down_revision: Union[str, Sequence[str], None] = '0028'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'price_entries',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('provider', sa.String(8), nullable=False, server_default='aws'),
        sa.Column('region', sa.String(24), nullable=False),
        sa.Column('sku', sa.String(80), nullable=False),
        sa.Column('unit', sa.String(10), nullable=False),
        sa.Column('usd', sa.Float(), nullable=False),
        sa.Column('source', sa.String(20), nullable=False, server_default='aws_pricing_api'),
        sa.Column('fetched_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('provider', 'region', 'sku'),
    )
    op.create_table(
        'price_refreshes',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('provider', sa.String(8), nullable=False, server_default='aws'),
        sa.Column('status', sa.String(8), nullable=False),
        sa.Column('regions_ok', sa.String(400), nullable=False, server_default=''),
        sa.Column('regions_failed', sa.String(400), nullable=False, server_default=''),
        sa.Column('prices_stored', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table('price_refreshes')  # destructive-ok: drops only the table added by this revision
    op.drop_table('price_entries')  # destructive-ok: drops only the table added by this revision
