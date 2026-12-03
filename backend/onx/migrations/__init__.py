"""Database schema migrations (Alembic). Applied at API start (`onx.migrations.upgrade`) or with
`alembic upgrade head` from the backend directory."""
from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

log = logging.getLogger("onx.migrations")
logging.getLogger("alembic.runtime.plugins").setLevel(logging.WARNING)  # plugin setup lines on every start
HERE = Path(__file__).parent
BASELINE = "0001"
_LOCK_ID = 7_403_119  # PostgreSQL advisory lock key: one migrator at a time across replicas


def config(url: str | None = None) -> Config:
    from onx.config import get_settings
    cfg = Config()
    cfg.set_main_option("script_location", str(HERE))
    cfg.set_main_option("sqlalchemy.url", (url or get_settings().database_url).replace("%", "%%"))
    return cfg


def head() -> str:
    return ScriptDirectory.from_config(config()).get_current_head()


def current(conn) -> str | None:
    return MigrationContext.configure(conn).get_current_revision()


def upgrade(engine) -> str | None:
    """Bring the schema to the latest revision. A database created before migrations existed (tables present,
    no alembic_version) is stamped at the baseline first, then upgraded."""
    cfg = config(engine.url.render_as_string(hide_password=False))
    with engine.connect() as conn:
        pg = conn.dialect.name == "postgresql"
        if pg:
            conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _LOCK_ID})
            conn.commit()
        try:
            cfg.attributes["connection"] = conn
            tables = set(inspect(conn).get_table_names())
            before = current(conn)
            if before is None and "users" in tables:
                log.warning("existing schema without migration history: stamping baseline %s", BASELINE)
                command.stamp(cfg, BASELINE)
            command.upgrade(cfg, "head")
            conn.commit()
            after = current(conn)
            if after != before:
                log.info("database schema migrated %s -> %s", before, after)
            return after
        finally:
            if pg:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK_ID})
                conn.commit()
