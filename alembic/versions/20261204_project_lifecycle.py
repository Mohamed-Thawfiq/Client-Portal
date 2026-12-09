"""Add project request, proposal, change, preview and meeting lifecycle tables

Revision ID: 20261204b
Revises: 20261204
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204b"
down_revision: Union[str, Sequence[str], None] = "20261204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not inspector.has_table("project_requests"):
        op.create_table(
            "project_requests",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requester_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("budget", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="Submitted"),
            sa.Column("review_notes", sa.Text()),
            sa.Column("rejection_reason", sa.Text()),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="SET NULL")),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )

    if not inspector.has_table("proposals"):
        op.create_table(
            "proposals",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("enquiry_id", sa.Integer(), sa.ForeignKey("enquiries.id", ondelete="SET NULL")),
            sa.Column("project_request_id", sa.Integer(), sa.ForeignKey("project_requests.id", ondelete="SET NULL")),
            sa.Column("title", sa.String(), nullable=False),
            sa.Column("scope", sa.Text()),
            sa.Column("deliverables", sa.Text()),
            sa.Column("timeline", sa.Text()),
            sa.Column("pricing", sa.Text()),
            sa.Column("payment_terms", sa.Text()),
            sa.Column("conditions", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="Draft"),
            sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("expires_at", sa.DateTime(timezone=True)),
            sa.Column("accepted_at", sa.DateTime(timezone=True)),
            sa.Column("created_by_id", sa.Integer(), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )

    if not inspector.has_table("change_requests"):
        op.create_table(
            "change_requests",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requester_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("title", sa.String(), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("priority", sa.String(), nullable=False, server_default="Medium"),
            sa.Column("requested_outcome", sa.Text()),
            sa.Column("attachment_path", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="Submitted"),
            sa.Column("scope_assessment", sa.Text()),
            sa.Column("cost_assessment", sa.Text()),
            sa.Column("timeline_assessment", sa.Text()),
            sa.Column("revised_terms", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )

    if not inspector.has_table("preview_versions"):
        op.create_table(
            "preview_versions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("submitted_by_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("version_number", sa.String(), nullable=False),
            sa.Column("deployment_reference", sa.String()),
            sa.Column("preview_url", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="Submitted"),
            sa.Column("is_published", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("review_notes", sa.Text()),
            sa.Column("feedback", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )

    if not inspector.has_table("meeting_requests"):
        op.create_table(
            "meeting_requests",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requester_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="SET NULL")),
            sa.Column("preferred_date", sa.String(), nullable=False),
            sa.Column("preferred_time", sa.String(), nullable=False),
            sa.Column("purpose", sa.String(), nullable=False),
            sa.Column("notes", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="Requested"),
            sa.Column("confirmed_date", sa.String()),
            sa.Column("confirmed_time", sa.String()),
            sa.Column("reschedule_note", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )


def downgrade() -> None:
    for table_name in ("meeting_requests", "preview_versions", "change_requests", "proposals", "project_requests"):
        if sa.inspect(op.get_bind()).has_table(table_name):
            op.drop_table(table_name)
