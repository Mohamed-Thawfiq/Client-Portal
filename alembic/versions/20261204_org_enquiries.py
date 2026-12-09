"""Add organization memberships and public enquiries

Revision ID: 20261204
Revises: 20261203b
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204"
down_revision: Union[str, Sequence[str], None] = "20261203b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not inspector.has_table("organization_memberships"):
        op.create_table(
            "organization_memberships",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role", sa.String(), nullable=False, server_default="organization_member"),
            sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.UniqueConstraint("organization_id", "user_id", name="uq_org_membership"),
        )

    if not inspector.has_table("enquiries"):
        op.create_table(
            "enquiries",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("email", sa.String(), nullable=False),
            sa.Column("company", sa.String()),
            sa.Column("interest_type", sa.String()),
            sa.Column("interest_id", sa.Integer()),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("budget", sa.String()),
            sa.Column("attachment_name", sa.String()),
            sa.Column("attachment_path", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="New"),
            sa.Column("assigned_to_id", sa.Integer(), sa.ForeignKey("users.id")),
            sa.Column("internal_notes", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )

    for table_name in ("projects", "subscriptions", "invoices", "payments"):
        table = sa.inspect(bind).get_columns(table_name)
        if not any(column["name"] == "organization_id" for column in table):
            op.add_column(table_name, sa.Column("organization_id", sa.Integer(), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table_name in ("projects", "subscriptions", "invoices", "payments"):
        if inspector.has_table(table_name):
            columns = sa.inspect(bind).get_columns(table_name)
            if any(column["name"] == "organization_id" for column in columns):
                with op.batch_alter_table(table_name) as batch_op:
                    batch_op.drop_column("organization_id")
    if inspector.has_table("enquiries"):
        op.drop_table("enquiries")
    if inspector.has_table("organization_memberships"):
        op.drop_table("organization_memberships")
