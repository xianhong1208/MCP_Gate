"""tool calls reported by servers (#41)

Revision ID: c6e8a0b2d4f7
Revises: b5d7f9a1c3e6
Create Date: 2026-12-23 11:00:00

New table tool_calls: one row per tool call a server reported through POST /oauth/calls. Unique on (audience,
call_id), so a report sent twice is stored once. No existing table changes and nothing is backfilled.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c6e8a0b2d4f7'
down_revision: Union[str, Sequence[str], None] = 'b5d7f9a1c3e6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'tool_calls',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('call_id', sa.String(length=64), nullable=False),
        sa.Column('audience', sa.String(length=256), nullable=False),
        sa.Column('service_id', sa.Uuid(), nullable=True),
        sa.Column('tool_name', sa.String(length=128), nullable=False),
        sa.Column('outcome', sa.String(length=20), nullable=False),
        sa.Column('reason', sa.String(length=64), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('duration_ms', sa.Integer(), nullable=True),
        sa.Column('jti', sa.String(length=64), nullable=False),
        sa.Column('token_kind', sa.String(length=16), nullable=False),
        sa.Column('token_label', sa.String(length=128), nullable=True),
        sa.Column('client_id', sa.String(length=255), nullable=True),
        sa.Column('client_name', sa.String(length=128), nullable=True),
        sa.Column('sub', sa.String(length=128), nullable=False),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['service_id'], ['services.id'], name=op.f('fk_tool_calls_service_id_services'),
                                ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_tool_calls')),
        sa.UniqueConstraint('audience', 'call_id', name='uq_tool_calls_audience_call_id'),
    )
    op.create_index(op.f('ix_tool_calls_started_at'), 'tool_calls', ['started_at'], unique=False)
    op.create_index('ix_tool_calls_service_id_tool_name_started_at', 'tool_calls',
                    ['service_id', 'tool_name', 'started_at'], unique=False)
    op.create_index('ix_tool_calls_sub_started_at', 'tool_calls', ['sub', 'started_at'], unique=False)


def downgrade() -> None:
    op.drop_table('tool_calls')
