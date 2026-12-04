"""Schema migrations: models and migration scripts must stay in sync, and upgrades must be repeatable."""
import os
import tempfile

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

import onx.models  # noqa: F401
from onx import migrations
from onx.db import Base


def _engines():
    """A fresh SQLite database, plus a PostgreSQL one when ONX_TEST_MIGRATIONS_PG_URL names an empty database."""
    path = os.path.join(tempfile.mkdtemp(prefix="onx-mig-"), "m.db")
    yield create_engine(f"sqlite:///{path}")
    pg = os.environ.get("ONX_TEST_MIGRATIONS_PG_URL")
    if pg:
        eng = create_engine(pg)
        with eng.begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        yield eng


@pytest.mark.parametrize("engine", list(_engines()), ids=lambda e: e.dialect.name)
def test_migrations_match_models_and_roundtrip(engine):
    assert migrations.upgrade(engine) == migrations.head()
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == [], f"models changed without a migration: alembic revision --autogenerate -m '...'\n{diff}"
    # idempotent
    assert migrations.upgrade(engine) == migrations.head()
    # full downgrade and upgrade again
    cfg = migrations.config(engine.url.render_as_string(hide_password=False))
    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "base")
        conn.commit()
        assert set(inspect(conn).get_table_names()) <= {"alembic_version"}
    assert migrations.upgrade(engine) == migrations.head()
    assert "users" in inspect(engine).get_table_names()


def test_legacy_schema_is_stamped_then_upgraded():
    """Databases created by the earlier create_all bootstrap have tables but no migration history."""
    engine = create_engine(f"sqlite:///{os.path.join(tempfile.mkdtemp(prefix='onx-mig-'), 'legacy.db')}")
    # the earlier bootstrap produced the baseline schema with no alembic_version table
    with engine.begin() as conn:
        cfg = migrations.config(engine.url.render_as_string(hide_password=False))
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, migrations.BASELINE)
        conn.execute(text("DROP TABLE alembic_version"))
        conn.execute(text("INSERT INTO users (username, email, full_name, password_hash, role, extra_permissions, is_active, "
                          "mfa_enabled, failed_logins, must_change_password, created_at, updated_at) VALUES "
                          "('legacy', 'legacy@lab.example', '', 'x', 'admin', '[]', 1, 0, 0, 0, '2026-01-01', '2026-01-01')"))
    with engine.connect() as conn:
        assert migrations.current(conn) is None
    assert migrations.upgrade(engine) == migrations.head()
    with engine.connect() as conn:  # existing rows kept, new columns filled with their defaults
        assert conn.execute(text("SELECT username, auth_source, external_subject FROM users")).all() == [("legacy", "local", None)]
