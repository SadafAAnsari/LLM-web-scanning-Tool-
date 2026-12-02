"""Append-only audit trail for scope-sensitive operations.

Audit entries never contain credentials, tokens, cookies or full response
bodies. They record who did what to which authorised target and when.
"""

from __future__ import annotations

import uuid

from ..database import Database
from ..models import AuditLog

SECRET_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "access_token",
    "refresh_token",
    "password",
    "secret",
    "api_key",
    "apikey",
    "bearer",
}


def _scrub(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in SECRET_KEYS:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = _scrub(item)
        return cleaned
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str) and len(value) > 1000:
        return value[:1000] + "…"
    return value


def record_audit(
    database: Database,
    event: str,
    *,
    target: str | None = None,
    scan_id: str | None = None,
    detail: dict | None = None,
    actor: str = "operator",
) -> None:
    """Best-effort audit write. Never let auditing break a scan."""
    try:
        with database.session() as session:
            session.add(
                AuditLog(
                    id=uuid.uuid4().hex,
                    event=event[:80],
                    actor=(actor or "operator")[:120],
                    target=(target or None) and str(target)[:1000],
                    scan_id=(scan_id or None) and str(scan_id)[:32],
                    detail=_scrub(detail or {}),
                )
            )
    except Exception:  # pragma: no cover - defensive
        # Auditing must not take the application down; the caller already logs.
        pass


__all__ = ["record_audit"]
