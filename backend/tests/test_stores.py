"""Tests for the AI analysis and remediation persistence helpers.

These functions are the boundary between validated model output and the
database. The guarantees are: analyses are upserted rather than duplicated,
failed outcomes clear stale text, and developer source snippets are never
stored.
"""

from __future__ import annotations

import uuid

import pytest

from app.ai.analyzer import AnalysisOutcome, RemediationOutcome
from app.constants import AiStatus
from app.models import AiAnalysis, Finding, RemediationAdvice, Scan
from app.schemas.finding import AiAnalysisOutput
from app.schemas.remediation import RemediationOutput, RemediationRequest
from app.services.analysis_store import finding_to_ai_payload, persist_analysis
from app.services.remediation_store import (
    advice_to_out,
    finding_to_payload,
    generate_advice,
    get_advice,
)


def _seed(app) -> str:
    scan_id = uuid.uuid4().hex
    finding_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(
            Scan(
                id=scan_id,
                target_id="juice-shop",
                target_label="Juice Shop",
                target_url_display="http://localhost:3000",
                target_url_internal="http://juice-shop:3000",
                mode="checks_only",
                status="completed",
                summary={},
            )
        )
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
                evidence="header missing",
                description="The response has no CSP.",
                remediation="Add a CSP.",
                cwe_id="CWE-693",
                dedup_hash=f"hash-{finding_id}",
            )
        )
    return finding_id


def _analysis_output() -> AiAnalysisOutput:
    return AiAnalysisOutput(
        summary="The response omits a Content-Security-Policy header.",
        observed_facts=["No CSP header was present."],
        assessment="This is a configuration gap, not proof of exploitability.",
        evidence_support="supported",
        severity_recommendation="Low",
        remediation_steps=["Define a restrictive policy."],
        verification_steps=["Inspect the response headers."],
        limitations=["Only the root document was checked."],
        references=[],
    )


def _remediation_output() -> RemediationOutput:
    return RemediationOutput(
        language="python",
        explanation="Set a restrictive Content-Security-Policy header on every response.",
        root_cause="The framework does not add a CSP header by default.",
        risk="Without a CSP, injected scripts have fewer barriers.",
        remediation_steps=["Add the header in middleware."],
        secure_coding=["Use a nonce-based policy."],
        before_code="return response",
        after_code="response.headers['Content-Security-Policy'] = policy",
        testing_steps=["Load the page and inspect headers."],
        verification_steps=["Confirm the policy is present."],
        limitations=["A CSP is defence in depth."],
        references=[],
    )


# --- finding_to_ai_payload -------------------------------------------------


def test_the_ai_payload_is_scanner_facts_only(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        payload = finding_to_ai_payload(finding)
    assert payload["rule_id"] == "PY-HDR-001"
    assert payload["evidence"] == "header missing"
    # No AI fields leak into the scanner payload.
    assert "summary" not in payload
    assert "assessment" not in payload


def test_the_remediation_payload_matches_the_ai_payload(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        assert finding_to_payload(finding) == finding_to_ai_payload(finding)


# --- persist_analysis ------------------------------------------------------


def test_persist_analysis_stores_validated_output(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        persist_analysis(
            session,
            finding,
            AnalysisOutcome(
                status=AiStatus.COMPLETED,
                provider="ollama",
                model="qwen2.5:1.5b-instruct",
                data=_analysis_output(),
                duration_ms=120.5,
            ),
        )

    with app.state.db.session() as session:
        analysis = session.query(AiAnalysis).filter_by(finding_id=finding_id).one()
        assert analysis.status == AiStatus.COMPLETED
        assert analysis.summary.startswith("The response omits")
        assert analysis.severity_recommendation == "Low"
        assert analysis.completed_at is not None


def test_persist_analysis_upserts_instead_of_duplicating(app) -> None:
    finding_id = _seed(app)
    for status in (AiStatus.COMPLETED, AiStatus.PARTIAL):
        with app.state.db.session() as session:
            finding = session.get(Finding, finding_id)
            persist_analysis(
                session,
                finding,
                AnalysisOutcome(
                    status=status,
                    provider="ollama",
                    model="m",
                    data=_analysis_output(),
                ),
            )

    with app.state.db.session() as session:
        rows = session.query(AiAnalysis).filter_by(finding_id=finding_id).all()
        assert len(rows) == 1
        assert rows[0].status == AiStatus.PARTIAL


def test_a_failed_outcome_clears_stale_text(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        persist_analysis(
            session,
            finding,
            AnalysisOutcome(status=AiStatus.COMPLETED, provider="ollama", model="m", data=_analysis_output()),
        )
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        persist_analysis(
            session,
            finding,
            AnalysisOutcome(
                status=AiStatus.FAILED,
                provider="ollama",
                model="m",
                data=None,
                error="model returned invalid JSON",
            ),
        )

    with app.state.db.session() as session:
        analysis = session.query(AiAnalysis).filter_by(finding_id=finding_id).one()
        assert analysis.summary is None
        assert analysis.observed_facts == []
        assert analysis.error_message == "model returned invalid JSON"


def test_raw_model_output_is_truncated(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        persist_analysis(
            session,
            finding,
            AnalysisOutcome(
                status=AiStatus.COMPLETED,
                provider="ollama",
                model="m",
                data=_analysis_output(),
                raw_output="x" * 25000,
            ),
        )

    with app.state.db.session() as session:
        analysis = session.query(AiAnalysis).filter_by(finding_id=finding_id).one()
        assert len(analysis.raw_output) == 20000


def test_a_pending_outcome_has_no_completion_time(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        persist_analysis(
            session,
            finding,
            AnalysisOutcome(status=AiStatus.PENDING, provider="ollama", model=None),
        )

    with app.state.db.session() as session:
        analysis = session.query(AiAnalysis).filter_by(finding_id=finding_id).one()
        assert analysis.completed_at is None


# --- remediation_store -----------------------------------------------------


class FakeRemediationService:
    def __init__(self, outcome: RemediationOutcome) -> None:
        self.outcome = outcome
        self.seen: dict | None = None

    def recommend_remediation(self, payload, *, language=None, context=None, code_snippet=None):
        self.seen = {"payload": payload, "language": language, "context": context, "code_snippet": code_snippet}
        return self.outcome


def test_get_advice_returns_none_before_generation(app) -> None:
    finding_id = _seed(app)
    with app.state.db.session() as session:
        assert get_advice(session, finding_id) is None


def test_generate_advice_stores_validated_advice(app) -> None:
    finding_id = _seed(app)
    service = FakeRemediationService(
        RemediationOutcome(
            status="completed",
            provider="ollama",
            model="qwen2.5:1.5b-instruct",
            data=_remediation_output(),
            duration_ms=90.0,
        )
    )
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        advice = generate_advice(
            session,
            finding,
            service,
            RemediationRequest(language="python", context="Django middleware"),
        )

    assert advice.status == "completed"
    assert advice.language == "python"
    assert advice.after_code.startswith("response.headers")
    assert advice.completed_at is not None


def test_generate_advice_never_persists_the_source_snippet(app) -> None:
    finding_id = _seed(app)
    service = FakeRemediationService(
        RemediationOutcome(status="completed", provider="ollama", model="m", data=_remediation_output())
    )
    secret = "DB_PASSWORD=SUPERSECRETVALUE"
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        generate_advice(
            session,
            finding,
            service,
            RemediationRequest(language="python", code_snippet=secret),
        )

    assert service.seen["code_snippet"] == secret  # the model call did receive it
    with app.state.db.session() as session:
        advice = session.query(RemediationAdvice).filter_by(finding_id=finding_id).one()
        stored = " ".join(str(value) for value in advice.__dict__.values())
        assert "SUPERSECRETVALUE" not in stored


def test_a_failed_remediation_clears_stale_advice(app) -> None:
    finding_id = _seed(app)
    completed = FakeRemediationService(
        RemediationOutcome(status="completed", provider="ollama", model="m", data=_remediation_output())
    )
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        generate_advice(session, finding, completed, RemediationRequest(language="python"))

    failed = FakeRemediationService(
        RemediationOutcome(status="unavailable", provider="ollama", model=None, error="model offline")
    )
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        generate_advice(session, finding, failed, RemediationRequest(language="python"))

    with app.state.db.session() as session:
        advice = session.query(RemediationAdvice).filter_by(finding_id=finding_id).one()
        assert advice.status == "unavailable"
        assert advice.explanation is None
        assert advice.error_message == "model offline"


def test_advice_to_out_serialises_lists_and_timestamps(app) -> None:
    finding_id = _seed(app)
    service = FakeRemediationService(
        RemediationOutcome(status="completed", provider="ollama", model="m", data=_remediation_output())
    )
    with app.state.db.session() as session:
        finding = session.get(Finding, finding_id)
        advice = generate_advice(session, finding, service, RemediationRequest(language="python"))
        payload = advice_to_out(advice)

    assert payload.remediation_steps == ["Add the header in middleware."]
    assert payload.secure_coding == ["Use a nonce-based policy."]
    assert payload.created_at
    assert payload.completed_at is not None


def test_remediation_request_rejects_an_oversized_snippet() -> None:
    with pytest.raises(ValueError):
        RemediationRequest(code_snippet="x" * 20001)
