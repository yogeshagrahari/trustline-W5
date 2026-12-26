"""Database engine and session factory configuration."""

from __future__ import annotations

import os
from functools import lru_cache

from sqlalchemy import URL, create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker


def get_database_url() -> str:
    """Build the PostgreSQL URL from the documented POSTGRES_* environment."""
    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        return explicit_url

    return URL.create(
        drivername="postgresql+psycopg",
        username=os.getenv("POSTGRES_USER", "trustline"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        database=os.getenv("POSTGRES_DB", "trustline"),
    ).render_as_string(hide_password=False)


def make_engine(database_url: str | None = None) -> Engine:
    """Create an engine; connections are opened lazily on first DB operation."""
    url = database_url or get_database_url()
    options: dict[str, object] = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        options["connect_args"] = {"check_same_thread": False}
        if url.endswith(":memory:"):
            from sqlalchemy.pool import StaticPool
            options["poolclass"] = StaticPool
    else:
        options.update({"pool_size": 5, "max_overflow": 5, "pool_timeout": 20, "connect_args": {"connect_timeout": 5}})
    return create_engine(url, **options)


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Return the process-wide application engine."""
    return make_engine()


def make_session_factory(engine: Engine) -> sessionmaker:
    """Create short-lived SQLAlchemy sessions bound to one engine."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
