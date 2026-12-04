from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from onx.config import get_settings


class Base(DeclarativeBase):
    pass


_engine = None
_SessionLocal: sessionmaker | None = None


def init_engine(url: str | None = None):
    global _engine, _SessionLocal
    url = url or get_settings().database_url
    kwargs: dict = {"future": True, "pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            from sqlalchemy.pool import StaticPool
            kwargs["poolclass"] = StaticPool
    else:
        s = get_settings()
        kwargs.update(pool_size=s.db_pool_size, max_overflow=s.db_max_overflow, pool_timeout=10, pool_recycle=1800)
    _engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(_engine, "connect")
        def _fk(dbapi_conn, _):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_engine():
    if _engine is None:
        init_engine()
    return _engine


def SessionLocal() -> Session:
    if _SessionLocal is None:
        init_engine()
    return _SessionLocal()  # type: ignore[misc]


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def migrate() -> str | None:
    """Apply schema migrations (Alembic), or with ONX_AUTO_MIGRATE=false only check that the schema is current."""
    from onx import migrations
    engine = get_engine()
    if get_settings().auto_migrate:
        return migrations.upgrade(engine)
    with engine.connect() as conn:
        rev = migrations.current(conn)
    if rev != migrations.head():
        raise RuntimeError(f"database schema is at {rev}, expected {migrations.head()}: run `alembic upgrade head`")
    return rev


@contextmanager
def exclusive(key: int) -> Iterator[bool]:
    """Yields True in the one process (across API replicas and workers) that holds PostgreSQL advisory lock `key`,
    False elsewhere. Single-process SQLite deployments always get it."""
    engine = get_engine()
    if engine.dialect.name != "postgresql":
        yield True
        return
    with engine.connect() as conn:
        got = bool(conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}).scalar())
        conn.commit()
        try:
            yield got
        finally:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
                conn.commit()
