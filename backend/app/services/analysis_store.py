"""Persistence for AI analyses (kept separate from scanner findings)."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.analyzer import AnalysisOutcome
from ..constants import AiStatus
from ..models import AiAnalysis, Finding
from ..models.base import utcnow


def finding_to_ai_payload(finding: Finding) -> dict:
    """The scanner facts handed to the AI module (never AI output)."""
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "category": finding.category,
        "endpoint": finding.endpoint,
        "method": finding.method,
        "parameter": finding.parameter,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "cwe_id": finding.cwe_id,
        "wasc_id": finding.wasc_id,
        "evidence": finding.evidence,
        "description": finding.description,
        "remediation": finding.remediation,
        "source": finding.source,
    }


def persist_analysis(session: Session, finding: Finding, outcome: AnalysisOutcome) -> AiAnalysis:
    analysis = session.execute(
        select(AiAnalysis).where(AiAnalysis.finding_id == finding.id)
    ).scalar_one_or_none()
    if analysis is None:
        analysis = AiAnalysis(id=uuid.uuid4().hex, finding_id=finding.id)
        session.add(analysis)

    analysis.status = outcome.status
    analysis.provider = outcome.provider
    analysis.model = outcome.model
    analysis.retrieved_context = outcome.retrieved
    analysis.raw_output = (outcome.raw_output or "")[:20000] or None
    analysis.error_message = outcome.error
    analysis.duration_ms = outcome.duration_ms
    analysis.prompt_version = outcome.prompt_version
    analysis.completed_at = utcnow() if outcome.status in {
        AiStatus.COMPLETED,
        AiStatus.FAILED,
        AiStatus.UNAVAILABLE,
        AiStatus.DISABLED,
    } else None

    data = outcome.data
    if data is not None:
        analysis.summary = data.summary
        analysis.observed_facts = data.observed_facts
        analysis.assessment = data.assessment
        analysis.evidence_support = data.evidence_support
        analysis.severity_recommendation = data.severity_recommendation
        analysis.remediation_steps = data.remediation_steps
        analysis.verification_steps = data.verification_steps
        analysis.limitations = data.limitations
        analysis.references = [reference.model_dump() for reference in data.references]
    else:
        analysis.summary = None
        analysis.observed_facts = []
        analysis.assessment = None
        analysis.evidence_support = None
        analysis.severity_recommendation = None
        analysis.remediation_steps = []
        analysis.verification_steps = []
        analysis.limitations = []
        analysis.references = []

    session.flush()
    return analysis
