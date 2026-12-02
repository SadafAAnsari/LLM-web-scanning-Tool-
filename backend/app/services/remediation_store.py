"""Persistence helpers for AI remediation proposals.

Source snippets supplied by a developer are used for the model call and then
discarded. They are never written to the database, logs, reports or API
responses; only the generated advice is stored.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.analyzer import AnalysisService, RemediationOutcome
from ..models import Finding, RemediationAdvice
from ..models.base import utcnow
from ..schemas.remediation import RemediationAdviceOut, RemediationRequest

logger = logging.getLogger(__name__)


def finding_to_payload(finding: Finding) -> dict:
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


def advice_to_out(advice: RemediationAdvice) -> RemediationAdviceOut:
    return RemediationAdviceOut(
        id=advice.id,
        finding_id=advice.finding_id,
        status=advice.status,
        provider=advice.provider,
        model=advice.model,
        language=advice.language,
        explanation=advice.explanation,
        root_cause=advice.root_cause,
        risk=advice.risk,
        remediation_steps=list(advice.remediation_steps or []),
        secure_coding=list(advice.secure_coding or []),
        before_code=advice.before_code,
        after_code=advice.after_code,
        testing_steps=list(advice.testing_steps or []),
        verification_steps=list(advice.verification_steps or []),
        limitations=list(advice.limitations or []),
        references=list(advice.references or []),
        error_message=advice.error_message,
        prompt_version=advice.prompt_version,
        duration_ms=advice.duration_ms,
        created_at=advice.created_at.isoformat(),
        completed_at=advice.completed_at.isoformat() if advice.completed_at else None,
    )


def get_advice(session: Session, finding_id: str) -> RemediationAdvice | None:
    return session.execute(
        select(RemediationAdvice).where(RemediationAdvice.finding_id == finding_id)
    ).scalar_one_or_none()


def generate_advice(
    session: Session,
    finding: Finding,
    service: AnalysisService,
    request: RemediationRequest,
) -> RemediationAdvice:
    outcome: RemediationOutcome = service.recommend_remediation(
        finding_to_payload(finding),
        language=request.language,
        context=request.context,
        code_snippet=request.code_snippet,
    )

    advice = get_advice(session, finding.id)
    if advice is None:
        advice = RemediationAdvice(id=uuid.uuid4().hex, finding_id=finding.id)
        session.add(advice)

    advice.status = outcome.status
    advice.provider = outcome.provider
    advice.model = outcome.model
    advice.language = (request.language or (outcome.data.language if outcome.data else "auto"))[:40]
    advice.prompt_version = outcome.prompt_version
    advice.duration_ms = outcome.duration_ms
    advice.created_at = utcnow()
    advice.completed_at = utcnow() if outcome.status == "completed" else None
    advice.error_message = (outcome.error or "")[:1500] or None

    if outcome.data is not None:
        data = outcome.data
        advice.language = (data.language or advice.language)[:40]
        advice.explanation = data.explanation
        advice.root_cause = data.root_cause
        advice.risk = data.risk
        advice.remediation_steps = list(data.remediation_steps)
        advice.secure_coding = list(data.secure_coding)
        advice.before_code = data.before_code or None
        advice.after_code = data.after_code or None
        advice.testing_steps = list(data.testing_steps)
        advice.verification_steps = list(data.verification_steps)
        advice.limitations = list(data.limitations)
        advice.references = [item.model_dump() for item in data.references]
    else:
        advice.explanation = None
        advice.root_cause = None
        advice.risk = None
        advice.remediation_steps = []
        advice.secure_coding = []
        advice.before_code = None
        advice.after_code = None
        advice.testing_steps = []
        advice.verification_steps = []
        advice.limitations = []
        advice.references = []

    session.flush()
    logger.info(
        "Remediation advice for finding %s finished with status %s", finding.id, advice.status
    )
    return advice


__all__ = ["advice_to_out", "finding_to_payload", "generate_advice", "get_advice"]
