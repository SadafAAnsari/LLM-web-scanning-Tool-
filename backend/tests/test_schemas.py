"""Tests for request/response schema validation.

The schemas are the first line of defence for the API and the last line of
defence for model output, so their constraints are part of the contract.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.finding import (
    AiAnalysisOutput,
    BulkAnalysisRequest,
    FindingOut,
    ReferenceItem,
    ReviewUpdate,
)
from app.schemas.monitoring import MonitorCreate
from app.schemas.scan import ScanCreate


# --- ScanCreate ------------------------------------------------------------


def test_scan_create_defaults_to_a_passive_standard_scan() -> None:
    payload = ScanCreate(target_id="juice-shop")
    assert payload.mode == "passive"
    assert payload.depth == "standard"
    assert payload.authorization_confirmed is False


def test_scan_create_rejects_an_unknown_depth() -> None:
    with pytest.raises(ValidationError):
        ScanCreate(target_id="juice-shop", depth="extreme")


def test_scan_create_rejects_an_unknown_mode() -> None:
    with pytest.raises(ValidationError):
        ScanCreate(target_id="juice-shop", mode="active")


def test_scan_create_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ScanCreate(target_id="juice-shop", surprise=True)


def test_scan_create_rejects_an_empty_target_id() -> None:
    with pytest.raises(ValidationError):
        ScanCreate(target_id="")


# --- MonitorCreate ---------------------------------------------------------


def test_monitor_create_defaults_to_weekly_without_authorisation() -> None:
    payload = MonitorCreate(label="nightly", target_id="juice-shop")
    assert payload.frequency == "weekly"
    assert payload.authorization_confirmed is False


def test_monitor_create_rejects_an_unknown_frequency() -> None:
    with pytest.raises(ValidationError):
        MonitorCreate(label="x", target_id="juice-shop", frequency="hourly")


# --- ReferenceItem ---------------------------------------------------------


@pytest.mark.parametrize("url", ["https://owasp.org/", "http://example.test/path"])
def test_reference_item_accepts_http_and_https(url: str) -> None:
    assert ReferenceItem(title="A source", url=url).url == url


@pytest.mark.parametrize("url", ["ftp://example.test/", "javascript:alert(1)", "example.test"])
def test_reference_item_rejects_non_http_urls(url: str) -> None:
    with pytest.raises(ValidationError):
        ReferenceItem(title="A source", url=url)


def test_reference_item_requires_a_meaningful_title() -> None:
    with pytest.raises(ValidationError):
        ReferenceItem(title="ab", url="https://owasp.org/")


# --- AiAnalysisOutput ------------------------------------------------------


def _analysis(**overrides) -> dict:
    values = dict(
        summary="The response omits a Content-Security-Policy header.",
        observed_facts=["No CSP header was present."],
        assessment="This is a configuration gap, not proof of exploitability.",
        evidence_support="supported",
        severity_recommendation="Low",
        remediation_steps=["Define a restrictive policy."],
        verification_steps=["Inspect the headers."],
        limitations=["Only the root document was checked."],
    )
    values.update(overrides)
    return values


def test_analysis_output_accepts_a_complete_payload() -> None:
    output = AiAnalysisOutput(**_analysis())
    assert output.severity_recommendation == "Low"


def test_analysis_output_requires_a_remediation_step() -> None:
    with pytest.raises(ValidationError):
        AiAnalysisOutput(**_analysis(remediation_steps=[]))


def test_analysis_output_requires_a_limitation() -> None:
    with pytest.raises(ValidationError):
        AiAnalysisOutput(**_analysis(limitations=[]))


def test_analysis_output_caps_lists_at_twelve_items() -> None:
    output = AiAnalysisOutput(**_analysis(observed_facts=[f"fact {i}" for i in range(20)]))
    assert len(output.observed_facts) == 12


def test_analysis_output_truncates_oversized_items() -> None:
    output = AiAnalysisOutput(**_analysis(observed_facts=["x" * 5000]))
    assert len(output.observed_facts[0]) == 1200


def test_analysis_output_caps_references_at_six() -> None:
    references = [{"title": f"Source {i}", "url": f"https://owasp.org/{i}"} for i in range(10)]
    output = AiAnalysisOutput(**_analysis(references=references))
    assert len(output.references) == 6


def test_analysis_output_rejects_a_too_short_summary() -> None:
    with pytest.raises(ValidationError):
        AiAnalysisOutput(**_analysis(summary="short"))


def test_analysis_output_rejects_an_unknown_evidence_support() -> None:
    with pytest.raises(ValidationError):
        AiAnalysisOutput(**_analysis(evidence_support="vibes"))


# --- FindingOut / ReviewUpdate / BulkAnalysisRequest -----------------------


def test_finding_out_defaults_ai_status_to_pending() -> None:
    finding = FindingOut(
        id="f" * 32,
        scan_id="a" * 32,
        source="python",
        rule_id="PY-HDR-001",
        title="Missing CSP",
        category="Security headers",
        endpoint="/",
        severity="Low",
        human_status="unreviewed",
    )
    assert finding.ai_status == "pending"


def test_review_update_requires_a_known_status() -> None:
    assert ReviewUpdate(human_status="confirmed").human_status == "confirmed"
    with pytest.raises(ValidationError):
        ReviewUpdate(human_status="maybe")


def test_review_update_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ReviewUpdate(human_status="confirmed", severity="Critical")


def test_bulk_request_bounds_the_limit() -> None:
    assert BulkAnalysisRequest(limit=1).limit == 1
    assert BulkAnalysisRequest(limit=50).limit == 50
    with pytest.raises(ValidationError):
        BulkAnalysisRequest(limit=0)
    with pytest.raises(ValidationError):
        BulkAnalysisRequest(limit=51)
