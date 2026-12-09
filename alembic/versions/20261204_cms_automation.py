"""Add CMS and notification automation entities

Revision ID: 20261204d
Revises: 20261204c
Create Date: 2026-12-04
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "20261204d"
down_revision: Union[str, Sequence[str], None] = "20261204c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    tables = {
        "cms_pages": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("slug", sa.String(), nullable=False, unique=True),
            sa.Column("title", sa.String(), nullable=False),
            sa.Column("content", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="draft"),
            sa.Column("published_at", sa.DateTime(timezone=True)),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "services": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("slug", sa.String(), nullable=False, unique=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("summary", sa.Text()),
            sa.Column("description", sa.Text()),
            sa.Column("problems_addressed", sa.Text()),
            sa.Column("target_audience", sa.Text()),
            sa.Column("process", sa.Text()),
            sa.Column("deliverables", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="draft"),
            sa.Column("published_at", sa.DateTime(timezone=True)),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "articles": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("slug", sa.String(), nullable=False, unique=True),
            sa.Column("title", sa.String(), nullable=False),
            sa.Column("summary", sa.Text()),
            sa.Column("content", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="draft"),
            sa.Column("published_at", sa.DateTime(timezone=True)),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "media_assets": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("mime_type", sa.String()),
            sa.Column("storage_path", sa.String(), nullable=False),
            sa.Column("size", sa.Integer(), server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "content_revisions": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("entity_type", sa.String(), nullable=False),
            sa.Column("entity_id", sa.Integer(), nullable=False),
            sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id")),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("snapshot", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "notification_deliveries": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("channel", sa.String(), nullable=False, server_default="in_app"),
            sa.Column("template", sa.String(), nullable=False),
            sa.Column("body", sa.Text()),
            sa.Column("status", sa.String(), nullable=False, server_default="pending"),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_error", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
        "scheduled_actions": [
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("action_type", sa.String(), nullable=False),
            sa.Column("entity_type", sa.String()),
            sa.Column("entity_id", sa.Integer()),
            sa.Column("scheduled_for", sa.DateTime(timezone=True), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default="pending"),
            sa.Column("executed_at", sa.DateTime(timezone=True)),
            sa.Column("result", sa.Text()),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        ],
    }
    for table_name, columns in tables.items():
        if not inspector.has_table(table_name):
            op.create_table(table_name, *columns)

    product_columns = sa.inspect(bind).get_columns("products")
    for name in ("target_audience", "features", "launch_url", "demo_url", "documentation_url", "status"):
        if not any(column["name"] == name for column in product_columns):
            type_ = sa.String() if name in ("launch_url", "demo_url", "documentation_url", "status") else sa.Text()
            op.add_column("products", sa.Column(name, type_, nullable=True))
    if any(column["name"] == "status" for column in sa.inspect(bind).get_columns("products")):
        op.execute("UPDATE products SET status = 'published' WHERE status IS NULL")


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table_name in (
        "scheduled_actions", "notification_deliveries", "content_revisions",
        "media_assets", "articles", "services", "cms_pages",
    ):
        if inspector.has_table(table_name):
            op.drop_table(table_name)
