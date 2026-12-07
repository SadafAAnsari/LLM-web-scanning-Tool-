"""Tests for scan orchestration decisions.

These tests never start a real scan. They cover the validation gates, the
in-memory/DB cancellation state, the scanner configuration snapshot and the
defence-in-depth alert filter — all pure decisions made before any network call.
"""

from __future__ import annotations

import uuid

import pytest

from app.constants import ScanStatus
from app.models import Scan
from app.models.base import utcnow
from app.scanner.scope_guard import ScopeViolation
from app.services.scan_service import ScanConflictError, ScanService


def _scan(**overrides) -> Scan:
    values = dict(
        id=uuid.uuid4().hex,
        target_id="juice-shop",
        target_label="OWASP Juice Shop",
        target_url_display="http://localhost:3000",
        target_url_internal="http://127.0.0.1:3000",
        mode="checks_only",
        status=ScanStatus.QUEUED,
        stage="Queued",
        progress=0,
        scanner_config={},
        summary={},
        ai_status="pending",
    )
    values.update(overrides)
    return Scan(**values)


def _service(app) -> ScanService:
    return app.state.scans


# --- list_modes / targets --------------------------------------------------


def test_list_modes_exposes_both_profiles(app) -> None:
    modes = {item["id"]: item for item in _service(app).list_modes()}
    assert set(modes) == {"passive", "checks_only"}
    assert modes["passive"]["requires_zap"] is True
    assert modes["checks_only"]["requires_zap"] is False


def test_target_for_returns_the_bundled_target(app) -> None:
    target = _service(app).target_for("juice-shop")
    assert target.id == "juice-shop"
    assert target.allowed_port == 3000


def test_target_for_rejects_an_unapproved_id(app) -> None:
    with pytest.raises(ScopeViolation) as error:
        _service(app).target_for("production")
    assert error.value.code == "target_not_approved"


# --- create_scan validation ------------------------------------------------


def test_an_unknown_depth_is_rejected_before_anything_else(app) -> None:
    with pytest.raises(ScopeViolation) as error:
        _service(app).create_scan("juice-shop", "checks_only", depth="extreme")
    assert error.value.code == "invalid_depth"


def test_custom_scan_requires_authorisation(app) -> None:
    with pytest.raises(ScopeViolation) as error:
        _service(app).create_scan(
            "custom", "checks_only", target_url="https://example.test", authorization_confirmed=False
        )
    assert error.value.code == "authorization_required"


def test_custom_scan_requires_a_url(app) -> None:
    with pytest.raises(ScopeViolation) as error:
        _service(app).create_scan("custom", "checks_only", authorization_confirmed=True)
    assert error.value.code == "missing_target_url"


def test_custom_targets_can_be_disabled(app) -> None:
    settings = app.state.settings.model_copy(update={"allow_custom_targets": False})
    service = ScanService(settings, app.state.db, app.state.analysis)
    try:
        with pytest.raises(ScopeViolation) as error:
            service.create_scan(
                "custom",
                "checks_only",
                target_url="https://example.test",
                authorization_confirmed=True,
            )
        assert error.value.code == "custom_targets_disabled"
    finally:
        service.shutdown()


def test_a_second_scan_is_refused_while_one_is_active(app) -> None:
    with app.state.db.session() as session:
        session.add(_scan(status=ScanStatus.RUNNING))
    with pytest.raises(ScanConflictError):
        _service(app).create_scan("juice-shop", "checks_only")


# --- cancellation ----------------------------------------------------------


def test_cancelling_a_queued_scan_marks_it_cancelled(app) -> None:
    scan = _scan()
    with app.state.db.session() as session:
        session.add(scan)
    cancelled = _service(app).request_cancel(scan.id)
    assert cancelled.status == ScanStatus.CANCELLED
    assert cancelled.stage == "Cancelled before start"
    assert cancelled.finished_at is not None


def test_cancelling_a_finished_scan_leaves_it_alone(app) -> None:
    scan = _scan(status=ScanStatus.COMPLETED)
    with app.state.db.session() as session:
        session.add(scan)
    result = _service(app).request_cancel(scan.id)
    assert result.status == ScanStatus.COMPLETED
    assert result.cancel_requested is False


def test_cancelling_an_unknown_scan_raises(app) -> None:
    with pytest.raises(KeyError):
        _service(app).request_cancel("missing")


def test_is_cancelled_reads_the_persisted_flag(app) -> None:
    scan = _scan(cancel_requested=True)
    with app.state.db.session() as session:
        session.add(scan)
    assert _service(app)._is_cancelled(scan.id) is True


def test_progress_is_clamped_between_zero_and_one_hundred(app) -> None:
    scan = _scan(status=ScanStatus.RUNNING)
    with app.state.db.session() as session:
        session.add(scan)
    service = _service(app)
    service._progress(scan.id, 150, "too far")
    assert service.get_scan(scan.id).progress == 100
    service._progress(scan.id, -20, "too low")
    assert service.get_scan(scan.id).progress == 0


# --- scanner configuration snapshot ---------------------------------------


def test_the_config_records_a_standard_scan(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    config = service._scanner_config(target, "passive", service.internal_url(target), {"confirmed": True})
    assert config["depth"] == "standard"
    assert config["zap"]["enabled"] is True
    assert config["zap"]["active_scan"] is False
    assert config["limits"]["max_requests"] == service.settings.scan_max_requests


def test_the_config_records_a_deep_scan(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    config = service._scanner_config(
        target, "passive", service.internal_url(target), {"confirmed": True}, depth="deep"
    )
    assert config["depth"] == "deep"
    assert config["limits"]["max_requests"] == service.settings.deep_scan_max_requests
    assert config["limits"]["crawl_depth"] >= 3
    assert config["limits"]["max_concurrency"] == service.settings.deep_max_concurrency


def test_checks_only_disables_zap_in_the_snapshot(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    config = service._scanner_config(target, "checks_only", service.internal_url(target))
    assert config["zap"]["enabled"] is False


# --- alert filtering -------------------------------------------------------


def _alert(*instances: str) -> dict:
    return {"alert": "Test", "instances": [{"uri": uri} for uri in instances]}


def test_alert_filter_keeps_in_scope_instances(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    kept = service._filter_zap_alerts(
        [_alert("http://127.0.0.1:3000/", "http://127.0.0.1:3000/login")], target
    )
    assert len(kept) == 1
    assert len(kept[0]["instances"]) == 2


def test_alert_filter_drops_out_of_scope_hosts(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    assert service._filter_zap_alerts([_alert("http://evil.test:3000/")], target) == []


def test_alert_filter_drops_the_wrong_port(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    assert service._filter_zap_alerts([_alert("http://127.0.0.1:3001/")], target) == []


def test_alert_filter_keeps_an_alert_without_instances(app) -> None:
    service = _service(app)
    target = service.target_for("juice-shop")
    assert len(service._filter_zap_alerts([{"alert": "No instances"}], target)) == 1


# --- AI triage status ------------------------------------------------------


def test_ai_triage_is_disabled_when_the_setting_is_off(app) -> None:
    scan = _scan(status=ScanStatus.RUNNING)
    with app.state.db.session() as session:
        session.add(scan)
    summary: dict = {}
    _service(app)._triage_with_ai(scan.id, [("f" * 32, {"severity": "High"})], summary)
    assert summary["ai"]["status"] == "disabled"
    assert _service(app).get_scan(scan.id).ai_status == "disabled"


def test_ai_triage_is_skipped_when_there_are_no_findings(app) -> None:
    settings = app.state.settings.model_copy(update={"ai_enabled": True})
    service = ScanService(settings, app.state.db, app.state.analysis)
    try:
        summary: dict = {}
        service._triage_with_ai("missing-scan", [], summary)
        assert summary["ai"]["status"] == "skipped"
        assert summary["ai"]["analysed"] == 0
    finally:
        service.shutdown()
