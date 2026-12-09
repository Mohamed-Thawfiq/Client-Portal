"""Initial Zonic schema

Revision ID: 20261203
Revises:
Create Date: 2026-12-03
"""
from typing import Sequence, Union
from alembic import op
from app.database import Base
from app import models

revision: str = "20261203"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    pass
