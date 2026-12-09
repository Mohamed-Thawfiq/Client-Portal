"""Add per-user notification preferences

Revision ID: 20261203b
Revises: 20261203
Create Date: 2026-12-03
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261203b"
down_revision: Union[str, Sequence[str], None] = "20261203"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("notification_preferences"):
        op.create_table(
            "notification_preferences",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("email_updates", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("project_updates", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("billing_updates", sa.Boolean(), nullable=False, server_default=sa.true()),
        )


def downgrade() -> None:
    bind = op.get_bind()
    if sa.inspect(bind).has_table("notification_preferences"):
        op.drop_table("notification_preferences")
