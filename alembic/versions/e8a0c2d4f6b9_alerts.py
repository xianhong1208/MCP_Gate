"""alerts and alert rule settings (#45)

Revision ID: e8a0c2d4f6b9
Revises: d7f9b1c3e5a8
Create Date: 2026-12-23 18:00:00

New tables alerts and alert_rules. No existing table changes and nothing is backfilled: a rule without a row has its
defaults.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e8a0c2d4f6b9'
down_revision: Union[str, Sequence[str], None] = 'd7f9b1c3e5a8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'alerts',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('rule', sa.String(length=32), nullable=False),
        sa.Column('key', sa.Text(), nullable=False),
        sa.Column('details', sa.Text(), nullable=False),
        sa.Column('opened_at', sa.DateTime(), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_alerts')),
    )
    op.create_index(op.f('ix_alerts_opened_at'), 'alerts', ['opened_at'], unique=False)
    op.create_index(op.f('ix_alerts_closed_at'), 'alerts', ['closed_at'], unique=False)
    op.create_table(
        'alert_rules',
        sa.Column('rule', sa.String(length=32), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('settings', sa.Text(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('updated_by', sa.String(length=256), nullable=True),
        sa.PrimaryKeyConstraint('rule', name=op.f('pk_alert_rules')),
    )


def downgrade() -> None:
    op.drop_table('alert_rules')
    op.drop_table('alerts')
