"""Database bootstrap.

SQLite is the default (and only required) database. The schema is created on
startup and a tiny ``schema_version`` table records the applied version so the
initialisation process is explicit and repeatable. Alembic can be introduced
later without changing the models.

PostgreSQL compatibility: SQLAlchemy 2.x models use portable types only, so
setting ``DATABASE_URL=postgresql+psycopg://...`` works after installing a
driver. No PostgreSQL-specific feature is required for version 1.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from .models import Base
from .models.base import utcnow

SCHEMA_VERSION = 1


class Database:
    def __init__(self, url: str) -> None:
        is_sqlite = url.startswith("sqlite")
        connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
        self.engine = create_engine(
            url,
            connect_args=connect_args,
            pool_pre_ping=True,
            future=True,
        )
        if is_sqlite:
            # WAL improves concurrent read/write behaviour for the API plus the
            # background scan worker. Foreign keys must be enabled per-connection.
            @event.listens_for(self.engine, "connect")
            def _set_sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        self.session_factory = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)

    def create_all(self) -> None:
        Base.metadata.create_all(self.engine)
        with self.engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE IF NOT EXISTS schema_version "
                    "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
                )
            )
            existing = connection.execute(text("SELECT MAX(version) FROM schema_version")).scalar()
            if existing is None:
                connection.execute(
                    text(
                        "INSERT INTO schema_version (version, applied_at) "
                        "VALUES (:v, :applied_at)"
                    ),
                    {"v": SCHEMA_VERSION, "applied_at": utcnow().isoformat(sep=" ")},
                )

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self.session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        self.engine.dispose()
