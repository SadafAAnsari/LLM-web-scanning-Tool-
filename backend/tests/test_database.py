from __future__ import annotations

import uuid
from datetime import datetime

import pytest
from app.database import SCHEMA_VERSION
from app.models import AiAnalysis, Finding, Scan
from app.models.base import utcnow
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError


def make_scan(**overrides) -> Scan:
    values = dict(
        id=uuid.uuid4().hex,
        target_id="juice-shop",
        target_label="OWASP Juice Shop (bundled lab)",
        target_url_display="http://localhost:3000",
        target_url_internal="http://127.0.0.1:3000",
        mode="passive",
        status="queued",
        stage="Queued",
        progress=0,
        scanner_config={"mode": "passive"},
        summary={},
        ai_status="pending",
    )
    values.update(overrides)
    return Scan(**values)


def test_schema_version_recorded(app):
    with app.state.db.session() as session:
        version = session.execute(text("SELECT MAX(version) FROM schema_version")).scalar()
    assert version >= 1


def test_create_all_is_idempotent_and_keeps_one_version_row(app):
    # create_all runs on every start; it must not add a row per boot.
    app.state.db.create_all()
    with app.state.db.session() as session:
        rows = session.execute(text("SELECT version FROM schema_version")).all()
    assert rows == [(SCHEMA_VERSION,)]


def test_schema_version_timestamp_is_a_plain_iso_string(app):
    # Storing the timestamp from Python keeps the statement portable to
    # PostgreSQL, where SQLite's datetime('now') does not exist.
    with app.state.db.session() as session:
        applied_at = session.execute(text("SELECT applied_at FROM schema_version")).scalar_one()
    assert datetime.fromisoformat(applied_at).year >= 2024


def test_session_rolls_back_on_error(app):
    scan_id = uuid.uuid4().hex
    with pytest.raises(RuntimeError):
        with app.state.db.session() as session:
            session.add(make_scan(id=scan_id))
            session.flush()
            raise RuntimeError("boom")

    with app.state.db.session() as session:
        assert session.get(Scan, scan_id) is None


def test_scan_and_findings_persist_across_sessions(app):
    scan_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(make_scan(id=scan_id))
        session.add(
            Finding(
                id=uuid.uuid4().hex,
                scan_id=scan_id,
                source="python",
                rule_id="PY-HDR-001",
                title="Missing CSP",
                category="Security headers",
                endpoint="/",
                severity="Medium",
                severity_rank=2,
                evidence="no header",
                description="d",
                remediation="r",
                dedup_hash="hash-1",
            )
        )

    # A brand new session (new connection) must see the committed data.
    with app.state.db.session() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert scan.created_at is not None
        count = session.execute(
            select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)
        ).scalar_one()
        assert count == 1


def test_unique_dedup_constraint_per_scan(app):
    scan_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(make_scan(id=scan_id))
        session.flush()
        session.add(
            Finding(
                id=uuid.uuid4().hex,
                scan_id=scan_id,
                source="zap",
                rule_id="ZAP-10038",
                title="CSP",
                category="Security headers",
                endpoint="/",
                severity="Medium",
                severity_rank=2,
                evidence="same",
                description="d",
                remediation="r",
                dedup_hash="duplicate",
            )
        )
    with pytest.raises(IntegrityError):
        with app.state.db.session() as session:
            session.add(
                Finding(
                    id=uuid.uuid4().hex,
                    scan_id=scan_id,
                    source="zap",
                    rule_id="ZAP-10038",
                    title="CSP",
                    category="Security headers",
                    endpoint="/",
                    severity="Medium",
                    severity_rank=2,
                    evidence="same",
                    description="d",
                    remediation="r",
                    dedup_hash="duplicate",
                )
            )


def test_deleting_scan_cascades_findings_and_analyses(app):
    scan_id = uuid.uuid4().hex
    finding_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(make_scan(id=scan_id))
        session.flush()
        session.add(
            Finding(
                id=finding_id,
                scan_id=scan_id,
                source="python",
                rule_id="PY-HDR-001",
                title="Missing CSP",
                category="Security headers",
                endpoint="/",
                severity="Medium",
                severity_rank=2,
                evidence="no header",
                description="d",
                remediation="r",
                dedup_hash="hash-cascade",
            )
        )
        session.flush()
        session.add(AiAnalysis(id=uuid.uuid4().hex, finding_id=finding_id, status="completed"))

    with app.state.db.session() as session:
        scan = session.get(Scan, scan_id)
        session.delete(scan)

    with app.state.db.session() as session:
        assert session.get(Scan, scan_id) is None
        assert session.get(Finding, finding_id) is None
        assert session.execute(select(func.count()).select_from(AiAnalysis)).scalar_one() == 0


def test_status_defaults_and_timestamps(app):
    scan_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(make_scan(id=scan_id))
    with app.state.db.session() as session:
        scan = session.get(Scan, scan_id)
        assert scan.status == "queued"
        assert scan.cancel_requested is False
        assert scan.created_at <= utcnow()
