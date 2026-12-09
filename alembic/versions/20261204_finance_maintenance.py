"""Add project financial, warranty and maintenance entities

Revision ID: 20261204c
Revises: 20261204b
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204c"
down_revision: Union[str, Sequence[str], None] = "20261204b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    tables = {
        "project_instalments": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("amount", sa.Float(), nullable=False),
            sa.Column("due_date", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default="Pending"),
            sa.Column("invoice_id", sa.Integer(), sa.ForeignKey("invoices.id", ondelete="SET NULL")),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "payment_schedules": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE")),
            sa.Column("agreement_id", sa.Integer()),
            sa.Column("category", sa.String(), nullable=False),
            sa.Column("amount", sa.Float(), nullable=False),
            sa.Column("due_date", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default="Pending"),
            sa.Column("reminder_history", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "bank_transfers": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="SET NULL")),
            sa.Column("schedule_id", sa.Integer(), sa.ForeignKey("payment_schedules.id", ondelete="SET NULL")),
            sa.Column("reference", sa.String(), nullable=False),
            sa.Column("proof_path", sa.String()),
            sa.Column("amount", sa.Float(), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default="Pending"),
            sa.Column("verified_by_id", sa.Integer(), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "receipts": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("payment_id", sa.Integer(), sa.ForeignKey("payments.id", ondelete="SET NULL")),
            sa.Column("bank_transfer_id", sa.Integer(), sa.ForeignKey("bank_transfers.id", ondelete="SET NULL")),
            sa.Column("number", sa.String(), unique=True, nullable=False),
            sa.Column("amount", sa.Float(), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default="Issued"),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "warranties": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("duration_days", sa.Integer(), nullable=False),
            sa.Column("start_date", sa.String(), nullable=False),
            sa.Column("expiry_date", sa.String(), nullable=False),
            sa.Column("coverage", sa.Text()),
            sa.Column("exclusions", sa.Text()),
            sa.Column("terms", sa.Text()),
            sa.Column("post_warranty_access_policy", sa.String(), nullable=False, server_default="read_only"),
            sa.Column("status", sa.String(), nullable=False, server_default="Active"),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "maintenance_agreements": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("price", sa.Float(), nullable=False),
            sa.Column("currency", sa.String(), nullable=False, server_default="INR"),
            sa.Column("billing_frequency", sa.String(), nullable=False, server_default="monthly"),
            sa.Column("scope", sa.Text()),
            sa.Column("included_services", sa.Text()),
            sa.Column("excluded_services", sa.Text()),
            sa.Column("start_date", sa.String()),
            sa.Column("next_billing", sa.String()),
            sa.Column("grace_period_days", sa.Integer(), nullable=False, server_default="7"),
            sa.Column("renewal_rules", sa.Text()),
            sa.Column("terms", sa.Text()),
            sa.Column("portal_access_policy", sa.String(), nullable=False, server_default="read_only"),
            sa.Column("status", sa.String(), nullable=False, server_default="Proposal"),
            sa.Column("accepted_at", sa.DateTime(timezone=True)),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "maintenance_cancellation_requests": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("agreement_id", sa.Integer(), sa.ForeignKey("maintenance_agreements.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requester_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("additional_explanation", sa.Text()),
            sa.Column("requested_end_date", sa.String()),
            sa.Column("status", sa.String(), nullable=False, server_default="Submitted"),
            sa.Column("effective_date", sa.String()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "maintenance_reactivation_requests": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requester_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("required_services", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="Submitted"),
            sa.Column("proposal_agreement_id", sa.Integer(), sa.ForeignKey("maintenance_agreements.id", ondelete="SET NULL")),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "maintenance_suspensions": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("agreement_id", sa.Integer(), sa.ForeignKey("maintenance_agreements.id", ondelete="CASCADE"), nullable=False),
            sa.Column("reason", sa.String(), nullable=False),
            sa.Column("suspended_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column("portal_access_policy", sa.String(), nullable=False),
            sa.Column("reactivated_at", sa.DateTime(timezone=True)),
        ],
    }
    for table_name, columns in tables.items():
        if not inspector.has_table(table_name):
            op.create_table(table_name, *columns)


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table_name in (
        "maintenance_suspensions", "maintenance_reactivation_requests",
        "maintenance_cancellation_requests", "maintenance_agreements", "warranties",
        "receipts", "bank_transfers", "payment_schedules", "project_instalments",
    ):
        if inspector.has_table(table_name):
            op.drop_table(table_name)
