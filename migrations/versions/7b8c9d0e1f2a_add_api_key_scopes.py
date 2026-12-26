"""Add scopes column to api_keys table

Revision ID: 7b8c9d0e1f2a
Revises: 6a7b8c9d0e1f
Create Date: 2026-11-01 16:30:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '7b8c9d0e1f2a'
down_revision: str | Sequence[str] | None = '6a7b8c9d0e1f'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column('api_keys', sa.Column('scopes', sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column('api_keys', 'scopes')
