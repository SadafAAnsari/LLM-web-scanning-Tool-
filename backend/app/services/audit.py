"""Append-only audit trail for scope-sensitive operations.

Audit entries never contain credentials, tokens, cookies or full response
bodies. They record who did what to which authorised target and when.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from ..database import Database
from ..models import AuditLog
from .redaction import redact_text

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
    "key",
    "secrets",
    "session",
    "sid",
    "signature",
    "credentials",
}

# A key is also treated as secret when it ends with one of these, so that
# vendor-prefixed names such as ``X-Api-Key`` or ``X-CSRF-Token`` are covered
# without listing every header spelling.
SECRET_KEY_SUFFIXES = ("-token", "-key", "-secret", "-password", "-signature", "-credential")


def _is_secret_key(key: object) -> bool:
    name = str(key).strip().lower().replace("_", "-")
    return name in SECRET_KEYS or name.endswith(SECRET_KEY_SUFFIXES)


def _scrub(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if _is_secret_key(key):
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = _scrub(item)
        return cleaned
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str):
        # Strip bearer tokens, JWTs and key=value secrets before storing the
        # value, then keep the historical 1000-character cap.
        scrubbed = redact_text(value[:1000], max_chars=1000)
        return scrubbed + "…" if len(value) > 1000 else scrubbed
    return value


def _build_entry(
    event: str,
    *,
    target: str | None,
    scan_id: str | None,
    detail: dict | None,
    actor: str,
) -> AuditLog:
    return AuditLog(
        id=uuid.uuid4().hex,
        event=event[:80],
        actor=(actor or "operator")[:120],
        target=_scrub(str(target)) if target else None,
        scan_id=(scan_id or None) and str(scan_id)[:32],
        detail=_scrub(detail or {}),
    )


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
                _build_entry(event, target=target, scan_id=scan_id, detail=detail, actor=actor)
            )
    except Exception:  # pragma: no cover - defensive
        # Auditing must not take the application down; the caller already logs.
        pass


def record_audit_in_session(
    session: Session,
    event: str,
    *,
    target: str | None = None,
    scan_id: str | None = None,
    detail: dict | None = None,
    actor: str = "operator",
) -> None:
    """Append an audit entry inside an existing request transaction.

    Use this when the caller is a request handler that has already written to
    the database. Opening a second connection there would wait for the request
    session's write lock and silently lose the entry after the busy timeout.
    """
    try:
        session.add(_build_entry(event, target=target, scan_id=scan_id, detail=detail, actor=actor))
    except Exception:  # pragma: no cover - defensive
        pass


__all__ = ["record_audit", "record_audit_in_session"]
