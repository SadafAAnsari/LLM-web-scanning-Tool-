"""ORM-to-schema serialisers.

Keeping these in one place guarantees the API, the reports and the tests all
render the same values.
"""

from __future__ import annotations

from typing import Iterable

from ..constants import AiStatus, normalize_cwe_id
from ..models import AiAnalysis, Finding, Scan
from ..schemas.finding import AnalysisOut, FindingDetail, FindingOut
from ..schemas.scan import ScanOut, SeverityCounts

SEVERITY_KEYS = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "informational",
}


def severity_counts(findings: Iterable[Finding]) -> SeverityCounts:
    counts = SeverityCounts()
    for finding in findings:
        key = SEVERITY_KEYS.get(finding.severity)
        if key:
            setattr(counts, key, getattr(counts, key) + 1)
        counts.total += 1
    return counts


def severity_counts_from_summary(summary: dict | None) -> SeverityCounts:
    if not summary:
        return SeverityCounts()
    by_severity = summary.get("by_severity") or {}
    return SeverityCounts(
        critical=int(by_severity.get("Critical", 0)),
        high=int(by_severity.get("High", 0)),
        medium=int(by_severity.get("Medium", 0)),
        low=int(by_severity.get("Low", 0)),
        informational=int(by_severity.get("Informational", 0)),
        total=int(summary.get("total", 0)),
    )


def analysis_to_out(analysis: AiAnalysis) -> AnalysisOut:
    return AnalysisOut(
        id=analysis.id,
        finding_id=analysis.finding_id,
        status=analysis.status,
        provider=analysis.provider,
        model=analysis.model,
        summary=analysis.summary,
        observed_facts=analysis.observed_facts or [],
        assessment=analysis.assessment,
        evidence_support=analysis.evidence_support,
        severity_recommendation=analysis.severity_recommendation,
        remediation_steps=analysis.remediation_steps or [],
        verification_steps=analysis.verification_steps or [],
        limitations=analysis.limitations or [],
        references=analysis.references or [],
        retrieved_context=analysis.retrieved_context or [],
        error_message=analysis.error_message,
        duration_ms=analysis.duration_ms,
        created_at=analysis.created_at,
        completed_at=analysis.completed_at,
        prompt_version=analysis.prompt_version,
    )


def finding_to_out(finding: Finding) -> FindingOut:
    return FindingOut(
        id=finding.id,
        scan_id=finding.scan_id,
        source=finding.source,
        rule_id=finding.rule_id,
        title=finding.title,
        category=finding.category,
        endpoint=finding.endpoint,
        method=finding.method,
        severity=finding.severity,
        confidence=finding.confidence,
        human_status=finding.human_status,
        ai_status=finding.analysis.status if finding.analysis else AiStatus.PENDING,
        cwe_id=normalize_cwe_id(finding.cwe_id),
        reference_url=finding.reference_url,
        has_remediation=bool(getattr(finding, "remediation_advice", None)),
    )


def finding_to_detail(finding: Finding) -> FindingDetail:
    scan = finding.scan
    advice = getattr(finding, "remediation_advice", None)
    if advice is not None:
        # Imported lazily: remediation_store depends on the AI schemas which
        # themselves import this module.
        from .remediation_store import advice_to_out

        advice_payload = advice_to_out(advice).model_dump(mode="json")
    else:
        advice_payload = None
    return FindingDetail(
        **finding_to_out(finding).model_dump(),
        parameter=finding.parameter,
        attack=finding.attack,
        evidence=finding.evidence,
        description=finding.description,
        remediation=finding.remediation,
        wasc_id=finding.wasc_id,
        zap_plugin_id=finding.zap_plugin_id,
        human_notes=finding.human_notes,
        reviewed_at=finding.reviewed_at,
        created_at=finding.created_at,
        analysis=analysis_to_out(finding.analysis) if finding.analysis else None,
        remediation_advice=advice_payload,
        scan={
            "id": scan.id,
            "target_label": scan.target_label,
            "target_url": scan.target_url_display,
            "mode": scan.mode,
            "status": scan.status,
            "created_at": scan.created_at.isoformat(),
            "ai_status": scan.ai_status,
        }
        if scan
        else None,
    )


def scan_to_out(scan: Scan) -> ScanOut:
    counts = severity_counts_from_summary(scan.summary)
    authorization = (scan.scanner_config or {}).get("authorization") or {}
    depth = str((scan.scanner_config or {}).get("depth") or "standard")
    return ScanOut(
        id=scan.id,
        target_id=scan.target_id,
        target_label=scan.target_label,
        target_url=scan.target_url_display,
        target_kind="custom" if scan.target_id == "custom" else "bundled",
        authorization_confirmed=bool(authorization.get("confirmed")),
        mode=scan.mode,
        depth=depth if depth in {"standard", "deep"} else "standard",
        status=scan.status,
        progress=scan.progress,
        stage=scan.stage,
        created_at=scan.created_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        ai_status=scan.ai_status,
        ai_model=scan.ai_model,
        error_message=scan.error_message,
        warning_message=scan.warning_message,
        severity_counts=counts,
        findings_total=counts.total,
    )
