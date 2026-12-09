"""Tests for the audit trail.

The important guarantees are: secrets never reach the table, long values are
truncated, and a broken audit write never takes down the caller.
"""

from __future__ import annotations

from app.database import Database
from app.models import AuditLog
from app.services.audit import SECRET_KEYS, _scrub, record_audit, record_audit_in_session


def test_secret_keys_are_redacted_at_the_top_level() -> None:
    cleaned = _scrub({"authorization": "Bearer abc", "target": "example.test"})
    assert cleaned["authorization"] == "[redacted]"
    assert cleaned["target"] == "example.test"


def test_secret_keys_are_redacted_in_nested_structures() -> None:
    cleaned = _scrub({"request": {"headers": {"Cookie": "session=1"}, "path": "/"}})
    assert cleaned["request"]["headers"]["Cookie"] == "[redacted]"
    assert cleaned["request"]["path"] == "/"


def test_redaction_is_case_insensitive() -> None:
    cleaned = _scrub({"API_KEY": "k", "Password": "p"})
    assert cleaned["API_KEY"] == "[redacted]"
    assert cleaned["Password"] == "[redacted]"


def test_lists_are_scrubbed_element_by_element() -> None:
    cleaned = _scrub([{"token": "t"}, {"note": "ok"}])
    assert cleaned[0]["token"] == "[redacted]"
    assert cleaned[1]["note"] == "ok"


def test_vendor_prefixed_secret_headers_are_redacted() -> None:
    cleaned = _scrub({"X-Api-Key": "k", "X-CSRF-Token": "t", "X-Auth-Token": "a"})
    assert all(value == "[redacted]" for value in cleaned.values())


def test_tokens_inside_free_text_are_redacted() -> None:
    cleaned = _scrub("Authorization: Bearer abcdefghijklmnop and token=secretvalue")
    assert "abcdefghijklmnop" not in cleaned
    assert "secretvalue" not in cleaned


def test_long_strings_are_truncated() -> None:
    cleaned = _scrub("x" * 1200)
    assert len(cleaned) == 1001
    assert cleaned.endswith("…")


def test_short_values_are_untouched() -> None:
    assert _scrub("short") == "short"
    assert _scrub(7) == 7


def test_every_documented_secret_key_is_covered() -> None:
    cleaned = _scrub({key: "value" for key in SECRET_KEYS})
    assert all(value == "[redacted]" for value in cleaned.values())


def test_record_audit_persists_a_scrubbed_row(tmp_path) -> None:
    database = Database(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    database.create_all()

    record_audit(
        database,
        "scan.started",
        target="http://127.0.0.1:3000",
        scan_id="b" * 32,
        detail={"authorization": "Bearer secret", "depth": "deep"},
    )

    with database.session() as session:
        row = session.query(AuditLog).one()
        assert row.event == "scan.started"
        assert row.actor == "operator"
        assert row.detail["authorization"] == "[redacted]"
        assert row.detail["depth"] == "deep"
        assert row.scan_id == "b" * 32


def test_record_audit_scrubs_the_target_url(tmp_path) -> None:
    database = Database(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    database.create_all()

    record_audit(database, "scan.started", target="http://app.test/?token=secretvalue&page=2")

    with database.session() as session:
        row = session.query(AuditLog).one()
        assert "secretvalue" not in row.target
        assert "page=2" in row.target


def test_record_audit_in_session_shares_the_callers_transaction(tmp_path) -> None:
    database = Database(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    database.create_all()

    with database.session() as session:
        record_audit_in_session(
            session,
            "remediation.generated",
            target="/",
            scan_id="c" * 32,
            detail={"token": "secret", "status": "completed"},
        )

    # The row is committed by the caller's transaction, not a second connection.
    with database.session() as session:
        row = session.query(AuditLog).one()
        assert row.event == "remediation.generated"
        assert row.detail["token"] == "[redacted]"
        assert row.detail["status"] == "completed"
        assert row.scan_id == "c" * 32


def test_record_audit_truncates_the_event_name(tmp_path) -> None:
    database = Database(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    database.create_all()

    record_audit(database, "e" * 200)

    with database.session() as session:
        row = session.query(AuditLog).one()
        assert len(row.event) == 80


def test_record_audit_never_raises_when_the_database_is_unavailable(tmp_path) -> None:
    # A path inside a file cannot be opened as a SQLite database.
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    database = Database(f"sqlite:///{(blocker / 'audit.db').as_posix()}")

    record_audit(database, "scan.started")  # must not raise
