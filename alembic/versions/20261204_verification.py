"""Add verified payment and idempotent automation fields

Revision ID: 20261204f
Revises: 20261204e
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204f"
down_revision: Union[str, Sequence[str], None] = "20261204e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _add(table: str, column: sa.Column) -> None:
    if not any(item["name"] == column.name for item in sa.inspect(op.get_bind()).get_columns(table)):
        op.add_column(table, column)


def upgrade() -> None:
    _add("scheduled_actions", sa.Column("idempotency_key", sa.String()))
    indexes = {item["name"] for item in sa.inspect(op.get_bind()).get_indexes("scheduled_actions")}
    if "ix_scheduled_actions_idempotency_key" not in indexes:
        op.create_index("ix_scheduled_actions_idempotency_key", "scheduled_actions", ["idempotency_key"], unique=True)
    _add("payments", sa.Column("subscription_id", sa.Integer()))
    _add("payments", sa.Column("verified_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    # Keep payment and job history intact.
    pass
