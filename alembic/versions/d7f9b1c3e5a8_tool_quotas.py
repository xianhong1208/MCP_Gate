"""quotas on tool calls (#43)

Revision ID: d7f9b1c3e5a8
Revises: c6e8a0b2d4f7
Create Date: 2026-12-23 16:00:00

New table tool_quotas. No existing table changes and nothing is backfilled: without a row nothing is limited.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd7f9b1c3e5a8'
down_revision: Union[str, Sequence[str], None] = 'c6e8a0b2d4f7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'tool_quotas',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('service_id', sa.Uuid(), nullable=False),
        sa.Column('subject_kind', sa.String(length=8), nullable=False),
        sa.Column('subject_id', sa.String(length=255), nullable=False),
        sa.Column('tools', sa.Text(), nullable=False),
        sa.Column('per_minute', sa.Integer(), nullable=True),
        sa.Column('per_day', sa.Integer(), nullable=True),
        sa.Column('note', sa.String(length=256), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String(length=256), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['service_id'], ['services.id'], name=op.f('fk_tool_quotas_service_id_services'),
                                ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_tool_quotas')),
    )
    op.create_index(op.f('ix_tool_quotas_service_id'), 'tool_quotas', ['service_id'], unique=False)
    op.create_index(op.f('ix_tool_quotas_subject_id'), 'tool_quotas', ['subject_id'], unique=False)


def downgrade() -> None:
    op.drop_table('tool_quotas')
