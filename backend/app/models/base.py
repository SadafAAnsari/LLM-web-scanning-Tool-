from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp (stored as naive UTC by SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
