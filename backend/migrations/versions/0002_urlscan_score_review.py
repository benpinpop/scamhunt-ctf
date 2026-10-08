"""Persist URLScan scores and their per-submission review decision."""

from alembic import op
import sqlalchemy as sa


revision = "0002_urlscan_score_review"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("submissions", sa.Column("urlscan_score", sa.SmallInteger(), nullable=True))
    op.add_column(
        "submissions",
        sa.Column("urlscan_score_reviewed", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade():
    op.drop_column("submissions", "urlscan_score_reviewed")
    op.drop_column("submissions", "urlscan_score")