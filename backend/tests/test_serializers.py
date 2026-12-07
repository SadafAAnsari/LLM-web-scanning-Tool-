"""Tests for the ORM-to-schema serialisers.

These functions are the single place where stored rows become API payloads, so
a regression here changes every screen and report at once.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from app.models import Scan
from app.services.serializers import (
    severity_counts,
    severity_counts_from_summary,
    scan_to_out,
)


def _scan(**overrides) -> Scan:
    values = dict(
        id="a" * 32,
        target_id="custom",
        target_label="Juice Shop",
        target_url_display="http://127.0.0.1:3000",
        target_url_internal="http://127.0.0.1:3000",
        mode="passive",
        status="completed",
        progress=100,
        stage="Completed",
        created_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        scanner_config={},
        summary={},
        ai_status="completed",
        ai_model=None,
        error_message=None,
        warning_message=None,
    )
    values.update(overrides)
    return Scan(**values)


# --- severity_counts -------------------------------------------------------


def test_severity_counts_counts_each_bucket() -> None:
    findings = [
        SimpleNamespace(severity="Critical"),
        SimpleNamespace(severity="High"),
        SimpleNamespace(severity="High"),
        SimpleNamespace(severity="Low"),
    ]
    counts = severity_counts(findings)
    assert (counts.critical, counts.high, counts.medium, counts.low) == (1, 2, 0, 1)
    assert counts.total == 4


def test_severity_counts_includes_unknown_severities_in_the_total() -> None:
    findings = [SimpleNamespace(severity="Weird"), SimpleNamespace(severity="Low")]
    counts = severity_counts(findings)
    assert counts.total == 2
    assert counts.low == 1
    assert counts.critical == counts.high == counts.medium == counts.informational == 0


def test_severity_counts_accepts_an_empty_iterable() -> None:
    counts = severity_counts([])
    assert counts.total == 0


# --- severity_counts_from_summary -----------------------------------------


def test_summary_counts_of_none_are_all_zero() -> None:
    counts = severity_counts_from_summary(None)
    assert counts.total == 0
    assert counts.critical == 0


def test_summary_counts_are_read_from_the_by_severity_map() -> None:
    counts = severity_counts_from_summary(
        {"total": 3, "by_severity": {"Critical": 1, "Low": 2}}
    )
    assert (counts.critical, counts.low, counts.total) == (1, 2, 3)


def test_summary_counts_coerce_numeric_strings() -> None:
    counts = severity_counts_from_summary({"by_severity": {"High": "2"}, "total": "2"})
    assert counts.high == 2
    assert counts.total == 2


def test_summary_counts_tolerate_a_missing_map() -> None:
    counts = severity_counts_from_summary({"total": 0})
    assert counts.total == 0


# --- scan_to_out -----------------------------------------------------------


def test_scan_to_out_marks_a_bundled_target() -> None:
    payload = scan_to_out(_scan(target_id="juice-shop"))
    assert payload.target_kind == "bundled"


def test_scan_to_out_marks_a_custom_target() -> None:
    payload = scan_to_out(_scan(target_id="custom"))
    assert payload.target_kind == "custom"


def test_scan_to_out_defaults_unknown_depth_to_standard() -> None:
    payload = scan_to_out(_scan(scanner_config={"depth": "experimental"}))
    assert payload.depth == "standard"


def test_scan_to_out_keeps_a_deep_scan() -> None:
    payload = scan_to_out(_scan(scanner_config={"depth": "deep"}))
    assert payload.depth == "deep"


def test_scan_to_out_reads_the_authorisation_flag() -> None:
    payload = scan_to_out(_scan(scanner_config={"authorization": {"confirmed": True}}))
    assert payload.authorization_confirmed is True


def test_scan_to_out_defaults_authorisation_to_false() -> None:
    payload = scan_to_out(_scan(scanner_config={}))
    assert payload.authorization_confirmed is False


def test_scan_to_out_exposes_the_finding_total() -> None:
    payload = scan_to_out(
        _scan(summary={"total": 4, "by_severity": {"High": 4}})
    )
    assert payload.findings_total == 4
    assert payload.severity_counts.high == 4
