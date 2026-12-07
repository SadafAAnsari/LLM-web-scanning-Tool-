"""Tests for the posture score.

The score is a communication aid, so the tests pin the exact arithmetic and the
clamping behaviour rather than a "feels right" range.
"""

from __future__ import annotations

from app.services.posture import WEIGHTS, posture_score


def test_no_findings_scores_one_hundred() -> None:
    assert posture_score({}) == 100.0


def test_one_critical_costs_its_weight() -> None:
    assert posture_score({"Critical": 1}) == 100.0 - WEIGHTS["Critical"]


def test_weights_are_additive_across_severities() -> None:
    counts = {"Critical": 1, "High": 2, "Medium": 1, "Low": 3, "Informational": 4}
    expected = 100.0 - (20.0 + 20.0 + 4.0 + 3.0 + 1.0)
    assert posture_score(counts) == round(expected, 1)


def test_score_is_clamped_at_zero() -> None:
    assert posture_score({"Critical": 50}) == 0.0


def test_score_is_clamped_at_one_hundred() -> None:
    assert posture_score({"Critical": 0}) == 100.0


def test_unknown_severity_is_ignored() -> None:
    assert posture_score({"Unknown": 10}) == 100.0


def test_none_and_missing_values_are_treated_as_zero() -> None:
    assert posture_score({"Critical": None, "High": 0}) == 100.0


def test_non_numeric_values_are_ignored() -> None:
    assert posture_score({"Critical": "many"}) == 100.0


def test_result_is_rounded_to_one_decimal() -> None:
    assert posture_score({"Informational": 2}) == 99.5


def test_weights_cover_every_documented_severity() -> None:
    assert set(WEIGHTS) == {"Critical", "High", "Medium", "Low", "Informational"}
