from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..constants import AiStatus, HumanStatus
from ..models import AiAnalysis, Finding, Scan
from ..models.base import utcnow
from ..schemas.finding import AnalysisOut, FindingDetail, FindingList, ReviewUpdate
from ..schemas.remediation import RemediationAdviceOut, RemediationRequest
from ..schemas.resolution import ResolutionGuide
from ..services.analysis_store import finding_to_ai_payload, persist_analysis
from ..services.audit import record_audit_in_session
from ..services.remediation_store import advice_to_out, generate_advice, get_advice
from ..services.resolution_guides import build_resolution_guide
from ..services.serializers import analysis_to_out, finding_to_detail, finding_to_out
from .deps import get_db

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("", response_model=FindingList)
def list_findings(
    session: Session = Depends(get_db),
    scan_id: str | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    category: str | None = Query(default=None, max_length=80),
    endpoint: str | None = Query(default=None, max_length=200),
    verification: HumanStatus | None = Query(default=None),
    source: str | None = Query(default=None, pattern="^(zap|python)$"),
    ai_status: AiStatus | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="severity", pattern="^(severity|created|title)$"),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> FindingList:
    conditions = []
    needs_join = False
    if scan_id:
        conditions.append(Finding.scan_id == scan_id)
    if severity:
        conditions.append(Finding.severity.in_(severity))
    if category:
        conditions.append(Finding.category == category)
    if endpoint:
        conditions.append(Finding.endpoint.ilike(f"%{endpoint}%"))
    if verification:
        conditions.append(Finding.human_status == verification)
    if source:
        conditions.append(Finding.source == source)
    if ai_status == "pending":
        needs_join = True
        conditions.append(AiAnalysis.id.is_(None))
    elif ai_status:
        needs_join = True
        conditions.append(AiAnalysis.status == ai_status)
    if q:
        pattern = f"%{q}%"
        conditions.append(
            or_(
                Finding.title.ilike(pattern),
                Finding.rule_id.ilike(pattern),
                Finding.endpoint.ilike(pattern),
                Finding.evidence.ilike(pattern),
            )
        )

    total_stmt = select(func.count(Finding.id)).select_from(Finding)
    if scan_id:
        total_stmt = total_stmt.where(Finding.scan_id == scan_id)
    total = session.execute(total_stmt).scalar_one()

    count_stmt = select(func.count(Finding.id)).select_from(Finding)
    if needs_join:
        count_stmt = count_stmt.outerjoin(AiAnalysis, AiAnalysis.finding_id == Finding.id)
    filtered_total = session.execute(count_stmt.where(*conditions)).scalar_one()

    stmt = select(Finding).options(selectinload(Finding.analysis), selectinload(Finding.remediation_advice))
    if needs_join:
        stmt = stmt.outerjoin(AiAnalysis, AiAnalysis.finding_id == Finding.id)
    stmt = stmt.where(*conditions)
    if sort == "created":
        stmt = stmt.order_by(Finding.created_at.desc())
    elif sort == "title":
        stmt = stmt.order_by(Finding.title.asc())
    else:
        stmt = stmt.order_by(Finding.severity_rank.asc(), Finding.created_at.desc())

    findings = session.execute(stmt.limit(limit).offset(offset)).scalars().unique().all()
    return FindingList(
        items=[finding_to_out(finding) for finding in findings],
        total=total,
        filtered_total=filtered_total,
    )


@router.get("/filters")
def finding_filters(session: Session = Depends(get_db)) -> dict:
    severities = [
        row[0]
        for row in session.execute(select(Finding.severity).distinct()).all()
        if row[0]
    ]
    categories = sorted(
        row[0] for row in session.execute(select(Finding.category).distinct()).all() if row[0]
    )
    sources = sorted(row[0] for row in session.execute(select(Finding.source).distinct()).all() if row[0])
    endpoints = [
        row[0]
        for row in session.execute(
            select(Finding.endpoint).distinct().order_by(Finding.endpoint).limit(200)
        ).all()
        if row[0]
    ]
    scans = session.execute(select(Scan).order_by(Scan.created_at.desc()).limit(50)).scalars().all()
    return {
        "severities": severities,
        "categories": categories,
        "sources": sources,
        "endpoints": endpoints,
        "verification_statuses": [status.value for status in HumanStatus],
        "ai_statuses": [status.value for status in AiStatus],
        "scans": [
            {
                "id": scan.id,
                # The browser converts this UTC timestamp to the viewer's local
                # time; formatting it here would force the server's timezone.
                "label": scan.target_label,
                "created_at": scan.created_at.isoformat(),
                "status": scan.status,
            }
            for scan in scans
        ],
    }


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: str, session: Session = Depends(get_db)) -> FindingDetail:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding_to_detail(finding)


@router.get("/{finding_id}/analysis", response_model=AnalysisOut)
def get_analysis(finding_id: str, session: Session = Depends(get_db)) -> AnalysisOut:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    if finding.analysis is None:
        raise HTTPException(
            status_code=404,
            detail="No AI analysis exists for this finding yet. POST to this endpoint to request one.",
        )
    return analysis_to_out(finding.analysis)


@router.post("/{finding_id}/analysis", response_model=AnalysisOut)
def request_analysis(finding_id: str, request: Request, session: Session = Depends(get_db)) -> AnalysisOut:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    service = request.app.state.analysis
    payload = finding_to_ai_payload(finding)
    outcome = service.analyse(payload)
    analysis = persist_analysis(session, finding, outcome)

    scan = session.get(Scan, finding.scan_id)
    if scan is not None and outcome.status == AiStatus.COMPLETED:
        scan.ai_model = outcome.model
        if scan.ai_status in {AiStatus.PENDING, AiStatus.SKIPPED, AiStatus.UNAVAILABLE, AiStatus.FAILED}:
            scan.ai_status = AiStatus.PARTIAL
    session.flush()
    return analysis_to_out(analysis)


@router.get("/{finding_id}/remediation", response_model=RemediationAdviceOut)
def get_remediation(finding_id: str, session: Session = Depends(get_db)) -> RemediationAdviceOut:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    advice = get_advice(session, finding_id)
    if advice is None:
        raise HTTPException(
            status_code=404,
            detail="No remediation proposal exists for this finding yet. POST to this endpoint to generate one.",
        )
    return advice_to_out(advice)


@router.post("/{finding_id}/remediation", response_model=RemediationAdviceOut)
def request_remediation(
    finding_id: str,
    payload: RemediationRequest,
    request: Request,
    session: Session = Depends(get_db),
) -> RemediationAdviceOut:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    service = request.app.state.analysis
    advice = generate_advice(session, finding, service, payload)
    record_audit_in_session(
        session,
        "remediation.generated",
        target=finding.endpoint,
        scan_id=finding.scan_id,
        detail={"finding_id": finding.id, "status": advice.status, "model": advice.model},
    )
    return advice_to_out(advice)


@router.get("/{finding_id}/resolution", response_model=ResolutionGuide)
def get_resolution(finding_id: str, session: Session = Depends(get_db)) -> ResolutionGuide:
    """Return a deterministic fix roadmap; works without an AI provider."""

    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return build_resolution_guide(finding)


@router.patch("/{finding_id}/review", response_model=FindingDetail)
def review_finding(
    finding_id: str, payload: ReviewUpdate, session: Session = Depends(get_db)
) -> FindingDetail:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    finding.human_status = payload.human_status
    finding.human_notes = payload.human_notes
    finding.reviewed_at = utcnow() if payload.human_status != HumanStatus.UNREVIEWED else None
    session.flush()
    return finding_to_detail(finding)
