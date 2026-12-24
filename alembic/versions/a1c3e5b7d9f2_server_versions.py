"""versions of the servers MCP Gate runs (#47)

Revision ID: a1c3e5b7d9f2
Revises: f9b1d3e5a7c0
Create Date: 2026-12-24 14:00:00

New table mcp_server_versions. No existing table changes and nothing is backfilled: a server without a row starts
as before, with whatever its command names.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a1c3e5b7d9f2'
down_revision: Union[str, Sequence[str], None] = 'f9b1d3e5a7c0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'mcp_server_versions',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('definition_id', sa.Uuid(), nullable=False),
        sa.Column('package_type', sa.String(length=8), nullable=False),
        sa.Column('package_name', sa.String(length=255), nullable=False),
        sa.Column('version', sa.String(length=64), nullable=False),
        sa.Column('as_of', sa.String(length=20), nullable=True),
        sa.Column('digest', sa.String(length=80), nullable=True),
        sa.Column('state', sa.String(length=16), nullable=False),
        sa.Column('found_at', sa.DateTime(), nullable=False),
        sa.Column('applied_at', sa.DateTime(), nullable=True),
        sa.Column('applied_by', sa.String(length=256), nullable=True),
        sa.ForeignKeyConstraint(['definition_id'], ['user_mcp_definitions.id'], ondelete='CASCADE',
                                name=op.f('fk_mcp_server_versions_definition_id_user_mcp_definitions')),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_mcp_server_versions')),
    )
    op.create_index(op.f('ix_mcp_server_versions_definition_id'), 'mcp_server_versions', ['definition_id'], unique=False)
    # One version in use per server, whatever two requests do at the same time
    op.create_index('uq_mcp_server_versions_current', 'mcp_server_versions', ['definition_id'], unique=True,
                    sqlite_where=sa.text("state = 'current'"), postgresql_where=sa.text("state = 'current'"))


def downgrade() -> None:
    op.drop_table('mcp_server_versions')
