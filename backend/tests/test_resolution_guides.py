"""Tests for the deterministic resolution roadmaps.

The guide must be reproducible from the rule/category alone and must never echo
response evidence or claim exploitability.
"""

from __future__ import annotations

from types import SimpleNamespace

from app.services.resolution_guides import (
    CATEGORY_GUIDES,
    RULE_GUIDES,
    build_resolution_guide,
)


def _finding(**overrides) -> SimpleNamespace:
    values = dict(
        id="f" * 32,
        rule_id="PY-HDR-001",
        title="Missing Content-Security-Policy",
        category="security headers",
        source="python",
        severity="Low",
        confidence="High",
        evidence="<script>alert(1)</script>",
        attack="payload",
        parameter="q",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_a_known_rule_uses_the_rule_guide() -> None:
    guide = build_resolution_guide(_finding())
    assert guide.generated_from == "rule"
    assert guide.rule_id == "PY-HDR-001"
    assert guide.effort == "Medium"


def test_every_guide_has_the_four_phases_in_order() -> None:
    guide = build_resolution_guide(_finding())
    assert [phase.phase for phase in guide.phases] == [
        "1. Prepare",
        "2. Fix",
        "3. Verify",
        "4. Prevent",
    ]
    assert all(phase.actions for phase in guide.phases)


def test_a_zap_category_falls_back_to_the_category_guide() -> None:
    guide = build_resolution_guide(
        _finding(rule_id="40018", category="SQL Injection", source="zap")
    )
    assert guide.generated_from == "category"
    assert guide.rule_id == "40018"


def test_category_aliases_are_canonicalised() -> None:
    guide = build_resolution_guide(_finding(rule_id="ZAP-1", category="XSS", source="zap"))
    assert guide.generated_from == "category"
    assert guide.category == "XSS"


def test_python_rules_never_use_a_zap_category_guide() -> None:
    guide = build_resolution_guide(
        _finding(rule_id="PY-UNKNOWN-999", category="SQL Injection", source="python")
    )
    assert guide.generated_from == "generic"


def test_an_unknown_finding_falls_back_to_the_generic_guide() -> None:
    guide = build_resolution_guide(
        _finding(rule_id="NOPE", category="something else", source="zap")
    )
    assert guide.generated_from == "generic"
    assert guide.phases


def test_the_guide_never_repeats_response_evidence() -> None:
    guide = build_resolution_guide(_finding())
    serialized = guide.model_dump_json()
    assert "<script>" not in serialized
    assert "payload" not in serialized


def test_two_findings_with_the_same_rule_get_the_same_roadmap() -> None:
    first = build_resolution_guide(_finding(evidence="alpha", attack="one"))
    second = build_resolution_guide(_finding(evidence="beta", attack="two"))
    assert first.summary == second.summary
    assert [p.actions for p in first.phases] == [p.actions for p in second.phases]
    assert first.acceptance_criteria == second.acceptance_criteria


def test_quick_hints_are_unique_and_not_empty() -> None:
    guide = build_resolution_guide(_finding())
    assert guide.quick_hints
    assert len(guide.quick_hints) == len(set(guide.quick_hints))
    assert all(hint.strip() for hint in guide.quick_hints)


def test_the_checklist_matches_the_acceptance_criteria() -> None:
    guide = build_resolution_guide(_finding())
    assert guide.checklist == guide.acceptance_criteria


def test_the_notice_states_the_limits_of_the_guide() -> None:
    guide = build_resolution_guide(_finding())
    assert "deterministic" in guide.notice.lower()
    assert "does not" in guide.notice.lower()


def test_all_reference_urls_are_https() -> None:
    for rule_id in list(RULE_GUIDES)[:5]:
        guide = build_resolution_guide(_finding(rule_id=rule_id))
        assert guide.references
        assert all(ref.url.startswith("https://") for ref in guide.references)


def test_every_category_guide_can_be_built() -> None:
    for category in CATEGORY_GUIDES:
        guide = build_resolution_guide(
            _finding(rule_id="ZAP-999", category=category, source="zap")
        )
        assert guide.generated_from == "category"
        assert guide.summary
