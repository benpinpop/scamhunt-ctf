"""Initial schema — every table for all build phases.

Revision ID: 0001_initial
Revises:
Create Date: 2026-09-23

The DDL lives in migrations/sql/0001_initial_{up,down}.sql so it can be read,
reviewed and tested directly with psql (tests/sql/schema_constraints.sql).
Those files are also the offline form of this migration.
"""
from pathlib import Path

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

_SQL_DIR = Path(__file__).resolve().parent.parent / "sql"


def _run_sql_file(name: str) -> None:
    sql = (_SQL_DIR / name).read_text(encoding="utf-8")
    # exec_driver_sql sends the script verbatim (no bind-parameter parsing);
    # no_parameters makes SQLAlchemy call cursor.execute(sql) with no params,
    # which psycopg runs via the simple query protocol (multi-statement OK).
    # Runs inside Alembic's transaction, so a failure leaves nothing behind.
    op.get_bind().exec_driver_sql(sql, execution_options={"no_parameters": True})


def upgrade():
    _run_sql_file("0001_initial_up.sql")


def downgrade():
    _run_sql_file("0001_initial_down.sql")
