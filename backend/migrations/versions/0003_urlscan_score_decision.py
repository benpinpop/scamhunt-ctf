"""Persist whether a reviewed URLscan score was approved or denied."""

from alembic import op
import sqlalchemy as sa


revision = "0003_urlscan_score_decision"
down_revision = "0002_urlscan_score_review"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "submissions",
        sa.Column("urlscan_score_approved", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.execute(
        "UPDATE submissions SET urlscan_score_approved = true WHERE urlscan_score_reviewed = true"
    )


def downgrade():
    op.drop_column("submissions", "urlscan_score_approved")