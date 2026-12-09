"""Tests for continuous monitoring.

Two things matter here: the finding comparison must be stable across scans, and
a schedule must never run without the authorisation attestation that a manual
scan requires.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from app.main import create_app
from app.models.base import utcnow
from app.scanner.scope_guard import ScopeViolation
from app.schemas.monitoring import MonitorCreate
from app.services.monitoring import (
    FREQUENCY_DAYS,
    MonitoringService,
    _next_run,
    _severity_counts,
    build_comparison,
    compare_findings,
)


def _finding(**overrides) -> SimpleNamespace:
    values = dict(
        source="python",
        rule_id="PY-HDR-001",
        endpoint="http://localhost:3000/",
        parameter=None,
        title="Missing CSP",
        severity="Low",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def _monitoring(app) -> MonitoringService:
    return app.state.monitoring


# --- _next_run -------------------------------------------------------------


def test_next_run_uses_the_frequency_in_days() -> None:
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert _next_run("daily", start) == start + timedelta(days=1)
    assert _next_run("weekly", start) == start + timedelta(days=7)
    assert _next_run("monthly", start) == start + timedelta(days=30)


def test_next_run_is_none_for_a_manual_schedule() -> None:
    assert _next_run("manual") is None


def test_next_run_is_none_for_an_unknown_frequency() -> None:
    assert _next_run("hourly") is None


def test_every_frequency_has_a_documented_interval() -> None:
    assert FREQUENCY_DAYS == {"daily": 1, "weekly": 7, "monthly": 30}


# --- compare_findings ------------------------------------------------------


def test_a_finding_present_in_both_scans_is_persistent() -> None:
    diff = compare_findings([_finding()], [_finding()])
    assert len(diff["persistent"]) == 1
    assert not diff["new"]
    assert not diff["resolved"]


def test_a_finding_only_in_the_current_scan_is_new() -> None:
    diff = compare_findings([_finding()], [])
    assert len(diff["new"]) == 1
    assert not diff["resolved"]


def test_a_finding_only_in_the_previous_scan_is_resolved() -> None:
    diff = compare_findings([], [_finding()])
    assert len(diff["resolved"]) == 1
    assert not diff["new"]


def test_identity_ignores_the_evidence_bearing_fields() -> None:
    current = [_finding(title="New title")]
    previous = [_finding(title="Old title")]
    diff = compare_findings(current, previous)
    assert len(diff["persistent"]) == 1
    assert not diff["new"]


def test_a_parameter_change_creates_a_new_finding() -> None:
    diff = compare_findings([_finding(parameter="q")], [_finding(parameter=None)])
    assert len(diff["new"]) == 1
    assert len(diff["resolved"]) == 1


def test_a_severity_change_is_reported_separately() -> None:
    diff = compare_findings([_finding(severity="High")], [_finding(severity="Low")])
    assert len(diff["severity_changes"]) == 1
    change = diff["severity_changes"][0]
    assert change.previous_severity == "Low"
    assert change.current_severity == "High"
    assert len(diff["persistent"]) == 1


def test_compare_against_no_previous_scan_marks_everything_new() -> None:
    diff = compare_findings([_finding(), _finding(rule_id="PY-TLS-001")], None)
    assert len(diff["new"]) == 2
    assert not diff["resolved"]


def test_comparison_keys_are_stable_strings() -> None:
    diff = compare_findings([_finding()], None)
    assert diff["new"][0].key == "python|PY-HDR-001|http://localhost:3000/|"


# --- _severity_counts / build_comparison -----------------------------------


def test_severity_counts_cover_all_buckets() -> None:
    counts = _severity_counts([_finding(severity="High"), _finding(severity="High")])
    assert counts["High"] == 2
    assert counts["Critical"] == 0
    assert set(counts) == {"Critical", "High", "Medium", "Low", "Informational"}


def test_severity_counts_ignore_unknown_severities() -> None:
    counts = _severity_counts([_finding(severity="Weird")])
    assert sum(counts.values()) == 0


def test_build_comparison_reports_a_positive_posture_delta_when_findings_drop() -> None:
    scan = SimpleNamespace(id="a" * 32, target_url_display="http://localhost:3000")
    previous = SimpleNamespace(id="b" * 32)
    comparison = build_comparison(
        None,
        scan,
        previous,
        current_findings=[],
        previous_findings=[_finding(severity="High")],
    )
    assert comparison.new_count == 0
    assert comparison.resolved_count == 1
    assert comparison.posture_delta == 10.0


def test_build_comparison_has_no_delta_without_a_previous_scan() -> None:
    scan = SimpleNamespace(id="a" * 32, target_url_display="http://localhost:3000")
    comparison = build_comparison(None, scan, None, current_findings=[_finding()], previous_findings=[])
    assert comparison.posture_delta is None
    assert comparison.previous_findings is None


# --- MonitoringService -----------------------------------------------------


def test_create_requires_authorisation(app) -> None:
    payload = MonitorCreate(label="nightly", target_id="juice-shop", frequency="daily")
    with pytest.raises(ScopeViolation) as error:
        _monitoring(app).create(payload)
    assert error.value.code == "authorization_required"


def test_create_requires_a_url_for_a_custom_target(app) -> None:
    payload = MonitorCreate(
        label="custom",
        target_id="custom",
        frequency="weekly",
        authorization_confirmed=True,
    )
    with pytest.raises(ScopeViolation) as error:
        _monitoring(app).create(payload)
    assert error.value.code == "missing_target_url"


def test_create_stores_an_authorised_bundled_schedule(app) -> None:
    payload = MonitorCreate(
        label="  nightly juice shop  ",
        target_id="juice-shop",
        frequency="daily",
        authorization_confirmed=True,
    )
    schedule = _monitoring(app).create(payload)
    assert schedule.label == "nightly juice shop"
    assert schedule.status == "active"
    assert schedule.authorization_confirmed is True
    assert schedule.next_run_at is not None
    # The stored URL is the approved target's display URL, never free-form input.
    assert schedule.target_url == "http://localhost:3000"


def test_create_ignores_a_target_url_supplied_for_a_bundled_target(app) -> None:
    payload = MonitorCreate(
        label="nightly",
        target_id="juice-shop",
        target_url="http://evil.example.com",
        frequency="daily",
        authorization_confirmed=True,
    )
    schedule = _monitoring(app).create(payload)
    assert schedule.target_url == "http://localhost:3000"


def test_a_custom_schedule_stores_the_normalised_origin(app, monkeypatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    payload = MonitorCreate(
        label="custom",
        target_id="custom",
        target_url="a.example.com",
        frequency="weekly",
        authorization_confirmed=True,
    )
    schedule = _monitoring(app).create(payload)
    assert schedule.target_url == "https://a.example.com/"


def test_a_revoked_schedule_cannot_be_resumed(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    service.set_status(schedule.id, "revoked")
    with pytest.raises(ValueError):
        service.set_status(schedule.id, "active")


def test_an_unknown_status_is_rejected(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    with pytest.raises(ValueError):
        service.set_status(schedule.id, "exploded")


def test_pausing_a_schedule_clears_the_next_run(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    paused = service.set_status(schedule.id, "paused")
    assert paused.next_run_at is None


def test_changing_frequency_recomputes_the_next_run(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    updated = service.update_frequency(schedule.id, label=None, frequency="weekly")
    assert updated.frequency == "weekly"
    assert updated.next_run_at is not None
    assert updated.next_run_at > utcnow() + timedelta(days=6)


def test_editing_a_paused_schedule_keeps_it_without_a_next_run(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    service.set_status(schedule.id, "paused")
    updated = service.update_frequency(schedule.id, label="renamed", frequency="weekly")
    assert updated.label == "renamed"
    assert updated.next_run_at is None


def test_run_now_requires_an_active_schedule(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    service.set_status(schedule.id, "paused")
    with pytest.raises(ValueError):
        service.run_now(schedule.id)


def test_the_schedule_limit_is_enforced(app) -> None:
    settings = app.state.settings.model_copy(update={"monitoring_max_schedules": 1})
    application = create_app(settings=settings)
    service = application.state.monitoring
    payload = MonitorCreate(
        label="one",
        target_id="juice-shop",
        frequency="daily",
        authorization_confirmed=True,
    )
    service.create(payload)
    with pytest.raises(ValueError):
        service.create(payload)


def test_delete_an_unknown_schedule_raises(app) -> None:
    with pytest.raises(KeyError):
        _monitoring(app).delete("does-not-exist")


def test_a_revoked_schedule_cannot_be_edited(app) -> None:
    service = _monitoring(app)
    schedule = service.create(
        MonitorCreate(
            label="nightly",
            target_id="juice-shop",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    service.set_status(schedule.id, "revoked")
    with pytest.raises(ValueError):
        service.update_frequency(schedule.id, label="renamed", frequency="weekly")
