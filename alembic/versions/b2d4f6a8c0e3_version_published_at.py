"""when a server's version was published (#47)

Revision ID: b2d4f6a8c0e3
Revises: a1c3e5b7d9f2
Create Date: 2026-12-24 16:30:00

New nullable column mcp_server_versions.published_at. Rows pinned before it keep NULL: not known.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b2d4f6a8c0e3'
down_revision: Union[str, Sequence[str], None] = 'a1c3e5b7d9f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('mcp_server_versions', sa.Column('published_at', sa.String(length=20), nullable=True))


def downgrade() -> None:
    op.drop_column('mcp_server_versions', 'published_at')
