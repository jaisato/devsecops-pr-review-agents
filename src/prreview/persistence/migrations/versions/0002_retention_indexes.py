"""indexes for the retention purge and the stale-approval sweep

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-08 03:10:00.000000
"""

from __future__ import annotations

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_webhook_deliveries_received", "webhook_deliveries", ["received_at"], unique=False)
    op.create_index("ix_review_runs_status_updated", "review_runs", ["status", "updated_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_review_runs_status_updated", table_name="review_runs")
    op.drop_index("ix_webhook_deliveries_received", table_name="webhook_deliveries")
