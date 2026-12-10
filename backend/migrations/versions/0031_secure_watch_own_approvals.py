"""EsySecure Watch stands on its own: approvals without a ticket, and its own outbox of person-to-person emails

Revision ID: 0031
Revises: 0030
Create Date: 2026-12-11 10:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0031'
down_revision: Union[str, Sequence[str], None] = '0030'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('action_requests') as b:
        b.alter_column('ticket_id', existing_type=sa.Integer(), nullable=True)
        b.add_column(sa.Column('summary', sa.String(300), nullable=True))
    op.create_table(
        'outbound_messages',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id'), nullable=False),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('event', sa.String(40), nullable=False),
        sa.Column('action_id', sa.Integer(), nullable=True),
        sa.Column('subject', sa.String(200), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('status', sa.String(8), nullable=False, server_default='queued'),
        sa.Column('reason', sa.String(80), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_outbound_messages_tenant_id', 'outbound_messages', ['tenant_id'])
    op.create_index('ix_outmsg_status', 'outbound_messages', ['status', 'id'])


def downgrade() -> None:
    op.drop_table('outbound_messages')  # destructive-ok: drops only the table added by this revision
    with op.batch_alter_table('action_requests') as b:
        b.drop_column('summary')  # destructive-ok: drops only the column added by this revision
        b.alter_column('ticket_id', existing_type=sa.Integer(), nullable=False)
