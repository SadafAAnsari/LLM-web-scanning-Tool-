"""Tests for the shared domain enumerations and normalisers.

Every screen, report and API response reads these, so a change to the mapping
changes the whole product at once.
"""

from __future__ import annotations

import pytest

from app.constants import (
    AiStatus,
    EvidenceSupport,
    HumanStatus,
    ScanMode,
    ScanStatus,
    Severity,
    SEVERITY_ORDER,
    normalize_cwe_id,
    normalize_severity,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("critical", Severity.CRITICAL),
        ("CRITICAL", Severity.CRITICAL),
        ("  High  ", Severity.HIGH),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
        ("informational", Severity.INFORMATIONAL),
        ("info", Severity.INFORMATIONAL),
        ("warning", Severity.MEDIUM),
    ],
)
def test_normalize_severity_maps_known_spellings(raw: str, expected: Severity) -> None:
    assert normalize_severity(raw) == expected


@pytest.mark.parametrize("raw", [None, "", "   ", "catastrophic"])
def test_normalize_severity_falls_back_to_informational(raw) -> None:
    assert normalize_severity(raw) == Severity.INFORMATIONAL


def test_severity_order_covers_every_severity() -> None:
    assert set(SEVERITY_ORDER) == set(Severity)


def test_severity_order_is_sorted_from_most_to_least_severe() -> None:
    ordered = [severity for severity, _ in sorted(SEVERITY_ORDER.items(), key=lambda item: item[1])]
    assert ordered == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFORMATIONAL,
    ]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CWE-693", "693"),
        ("cwe-693", "693"),
        ("693", "693"),
        (" CWE-79 ", "79"),
        ("CWE 89", "89"),
    ],
)
def test_normalize_cwe_id_strips_to_digits(raw: str, expected: str) -> None:
    assert normalize_cwe_id(raw) == expected


@pytest.mark.parametrize("raw", [None, "", "   "])
def test_normalize_cwe_id_returns_none_for_empty_values(raw) -> None:
    assert normalize_cwe_id(raw) is None


def test_normalize_cwe_id_keeps_a_non_numeric_value() -> None:
    assert normalize_cwe_id("not-a-number") == "not-a-number"


def test_enumerations_have_the_documented_values() -> None:
    assert {status.value for status in ScanStatus} == {
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
    }
    assert {mode.value for mode in ScanMode} == {"passive", "checks_only"}
    assert {status.value for status in AiStatus} == {
        "pending",
        "completed",
        "partial",
        "failed",
        "unavailable",
        "disabled",
        "skipped",
    }
    assert {support.value for support in EvidenceSupport} == {
        "supported",
        "partially_supported",
        "insufficient",
    }
    assert {status.value for status in HumanStatus} == {
        "unreviewed",
        "confirmed",
        "false_positive",
        "accepted_risk",
    }
