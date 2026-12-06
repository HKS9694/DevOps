"""a company keeps one AWS ExternalId across disconnect and reconnect

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-06 12:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0027'
down_revision: Union[str, Sequence[str], None] = '0026'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tenants', sa.Column('aws_external_id_enc', sa.Text(), nullable=True))
    # Existing connections keep their own ExternalId; the column is filled from it the next time the company saves the connection.


def downgrade() -> None:
    op.drop_column('tenants', 'aws_external_id_enc')  # destructive-ok: drops only the column added by this revision
