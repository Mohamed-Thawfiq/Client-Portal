"""Add task assignment, handover, organization invitation, entitlement and media metadata

Revision ID: 20261204e
Revises: 20261204d
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204e"
down_revision: Union[str, Sequence[str], None] = "20261204d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _add_if_missing(table: str, column: sa.Column) -> None:
    if not any(item["name"] == column.name for item in sa.inspect(op.get_bind()).get_columns(table)):
        op.add_column(table, column)


def upgrade() -> None:
    _add_if_missing("tasks", sa.Column("assignee_id", sa.Integer()))
    _add_if_missing("tasks", sa.Column("submitted_status", sa.String(), nullable=False, server_default="Not Submitted"))
    _add_if_missing("tasks", sa.Column("submission_notes", sa.Text()))
    _add_if_missing("projects", sa.Column("completed_at", sa.DateTime(timezone=True)))
    _add_if_missing("projects", sa.Column("handover_status", sa.String(), nullable=False, server_default="In Progress"))
    _add_if_missing("projects", sa.Column("final_delivery_url", sa.String()))
    _add_if_missing("projects", sa.Column("handover_notes", sa.Text()))
    _add_if_missing("subscriptions", sa.Column("entitlement_status", sa.String(), nullable=False, server_default="inactive"))
    _add_if_missing("subscriptions", sa.Column("entitlement_updated_at", sa.DateTime(timezone=True)))
    _add_if_missing("invitations", sa.Column("organization_id", sa.Integer()))
    _add_if_missing("invitations", sa.Column("membership_role", sa.String()))


def downgrade() -> None:
    # Keep added data columns on downgrade to avoid destructive data loss.
    pass
