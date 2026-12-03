"""Alembic environment. Uses the connection passed by onx.migrations.upgrade, or the configured URL (CLI)."""
from __future__ import annotations

from alembic import context
from sqlalchemy import create_engine

import onx.models  # noqa: F401  (register models)
from onx.db import Base

cfg = context.config
target_metadata = Base.metadata


def _configure(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True,
                      render_as_batch=connection.dialect.name == "sqlite")


def _url() -> str:
    from onx.config import get_settings
    return cfg.get_main_option("sqlalchemy.url") or get_settings().database_url


def run() -> None:
    conn = cfg.attributes.get("connection")
    if conn is not None:
        _configure(conn)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = create_engine(_url())
    with engine.connect() as connection:
        _configure(connection)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    run()
