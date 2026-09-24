"""The SQLAlchemy models and the SQL migration must describe the same schema."""
from pathlib import Path

from sqlalchemy import CheckConstraint, Column, UniqueConstraint, inspect

# Alembic's column-level comparison is reliable across versions; index and
# constraint comparison (functional/partial indexes especially) has changed
# between Alembic releases, so those are compared directly below instead.
ALEMBIC_OPS = {"add_table", "remove_table", "add_column", "remove_column", "modify_type", "modify_nullable"}


def _flatten(diffs):
    for diff in diffs:
        if isinstance(diff, list):
            yield from diff
        else:
            yield diff


def _include_object(obj, name, type_, reflected, compare_to):
    return not (type_ == "table" and name == "alembic_version")


def test_columns_match_migrated_schema(app):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from scamhunt.extensions import db

    with app.app_context(), db.engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True, "include_object": _include_object})
        diffs = [d for d in _flatten(compare_metadata(ctx, db.metadata)) if d[0] in ALEMBIC_OPS]
    assert diffs == [], "Models drifted from migrations/sql/0001_initial_up.sql:\n" + "\n".join(map(repr, diffs))


def _model_check_name(table, constraint):
    name = str(constraint.name)
    prefix = f"ck_{table.name}_"
    return name if name.startswith(prefix) else prefix + name


def test_indexes_and_constraints_match_migrated_schema(app):
    from scamhunt.extensions import db

    problems = []
    with app.app_context():
        insp = inspect(db.engine)
        for table in db.metadata.sorted_tables:
            # Indexes: name -> (unique, column names or None if functional, is_partial)
            model_idx = {
                idx.name: (
                    bool(idx.unique),
                    None if any(not isinstance(e, (Column, str)) for e in idx.expressions)
                    else [c.name for c in idx.columns],
                    idx.dialect_options["postgresql"]["where"] is not None,
                )
                for idx in table.indexes
            }
            db_idx = {
                ix["name"]: (
                    bool(ix["unique"]),
                    None if None in ix["column_names"] else list(ix["column_names"]),
                    "postgresql_where" in (ix.get("dialect_options") or {}),
                )
                for ix in insp.get_indexes(table.name)
                if not ix.get("duplicates_constraint")
            }
            if model_idx != db_idx:
                problems.append(f"{table.name} indexes: model={model_idx} db={db_idx}")

            model_uq = {c.name for c in table.constraints if isinstance(c, UniqueConstraint)}
            db_uq = {c["name"] for c in insp.get_unique_constraints(table.name)}
            if model_uq != db_uq:
                problems.append(f"{table.name} unique constraints: model={model_uq} db={db_uq}")

            model_ck = {_model_check_name(table, c) for c in table.constraints if isinstance(c, CheckConstraint)}
            db_ck = {c["name"] for c in insp.get_check_constraints(table.name)}
            if model_ck != db_ck:
                problems.append(f"{table.name} check constraints: model={sorted(model_ck)} db={sorted(db_ck)}")

            model_fk = {
                (tuple(fk.column_keys), fk.referred_table.name, (fk.ondelete or "NO ACTION").upper())
                for fk in table.foreign_key_constraints
            }
            db_fk = {
                (tuple(fk["constrained_columns"]), fk["referred_table"],
                 (fk.get("options", {}).get("ondelete") or "NO ACTION").upper())
                for fk in insp.get_foreign_keys(table.name)
            }
            if model_fk != db_fk:
                problems.append(f"{table.name} foreign keys: model={model_fk} db={db_fk}")
    assert problems == [], "\n".join(problems)


def test_expected_tables_exist(app):
    from scamhunt.extensions import db

    with app.app_context():
        tables = set(inspect(db.engine).get_table_names())
    assert {
        "users", "ctfs", "scoring_configs", "domain_intel", "submissions",
        "submission_wallets", "score_events", "audit_log", "app_settings", "alembic_version",
    } <= tables


def test_downgrade_then_upgrade_roundtrip(app):
    import flask_migrate

    from scamhunt.extensions import db

    with app.app_context():
        flask_migrate.downgrade(revision="base")
        assert "users" not in inspect(db.engine).get_table_names()
        flask_migrate.upgrade()
        assert "users" in inspect(db.engine).get_table_names()


def test_database_constraint_suite(app):
    """Runs tests/sql/schema_constraints.sql (self-rolling-back DO block)."""
    from scamhunt.extensions import db

    sql = (Path(__file__).resolve().parents[1] / "sql" / "schema_constraints.sql").read_text()
    with app.app_context(), db.engine.connect() as conn:
        conn.exec_driver_sql(sql, execution_options={"no_parameters": True})
        conn.rollback()
