"""Add provider boundary and synchronization metadata

Revision ID: 20261204g
Revises: 20261204f
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204g"
down_revision: Union[str, Sequence[str], None] = "20261204f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _add(table: str, column: sa.Column) -> None:
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns(table)}
    if column.name not in columns:
        op.add_column(table, column)


def upgrade() -> None:
    _add("subscriptions", sa.Column("provider_subscription_id", sa.String()))
    _add("subscriptions", sa.Column("entitlement_provider", sa.String()))
    _add("subscriptions", sa.Column("entitlement_external_id", sa.String()))
    _add("subscriptions", sa.Column("entitlement_sync_status", sa.String(), nullable=False, server_default="not_configured"))
    _add("subscriptions", sa.Column("entitlement_sync_error", sa.Text()))
    _add("subscriptions", sa.Column("entitlement_synced_at", sa.DateTime(timezone=True)))

    _add("meeting_requests", sa.Column("calendar_provider", sa.String()))
    _add("meeting_requests", sa.Column("provider_event_id", sa.String()))
    _add("meeting_requests", sa.Column("calendar_status", sa.String(), nullable=False, server_default="not_configured"))

    _add("notification_deliveries", sa.Column("provider_message_id", sa.String()))
    _add("notification_deliveries", sa.Column("delivery_status", sa.String(), nullable=False, server_default="queued"))
    _add("notification_deliveries", sa.Column("external_status_updated_at", sa.DateTime(timezone=True)))
    _add("notification_deliveries", sa.Column("next_attempt_at", sa.DateTime(timezone=True)))

    if "entitlement_syncs" not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table(
            "entitlement_syncs",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("subscription_id", sa.Integer(), sa.ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("provider", sa.String()),
            sa.Column("provider_reference", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="pending"),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("error", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP")),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP")),
        )


def downgrade() -> None:
    pass
