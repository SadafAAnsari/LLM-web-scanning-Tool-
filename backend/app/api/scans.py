from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..ai.analyzer import AnalysisService
from ..constants import AiStatus, HumanStatus, ScanStatus
from ..database import Database
from ..models import AiAnalysis, DiscoveredResource, Finding, Scan
from ..reports import build_pdf_report, build_report_context, write_html_report
from ..scanner.scope_guard import ScopeViolation
from ..schemas.finding import BulkAnalysisRequest, FindingList
from ..schemas.monitoring import ScanComparisonOut
from ..schemas.scan import ScanCreate, ScanList, ScanOut
from ..services.analysis_store import finding_to_ai_payload, persist_analysis
from ..services.audit import record_audit_in_session
from ..services.monitoring import build_comparison
from ..services.scan_service import ScanConflictError
from ..services.serializers import finding_to_out, scan_to_out
from .deps import get_app_settings, get_db

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _get_scan_or_404(session: Session, scan_id: str) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
def create_scan(payload: ScanCreate, request: Request, session: Session = Depends(get_db)) -> ScanOut:
    service = request.app.state.scans
    try:
        scan = service.create_scan(
            payload.target_id,
            str(payload.mode),
            target_url=payload.target_url,
            authorization_confirmed=payload.authorization_confirmed,
            authorization_notes=payload.authorization_notes,
            depth=payload.depth,
        )
    except ScopeViolation as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    except ScanConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit_in_session(
        session,
        "scan.created",
        target=scan.target_url_display,
        scan_id=scan.id,
        detail={
            "kind": scan.target_id,
            "mode": scan.mode,
            "depth": scan.scanner_config.get("depth", "standard"),
            "authorization_confirmed": scan.scanner_config.get("authorization", {}).get("confirmed"),
        },
    )
    return scan_to_out(scan)


@router.get("/{scan_id}/resources", response_model=dict)
def scan_resources(scan_id: str, session: Session = Depends(get_db)) -> dict:
    scan = _get_scan_or_404(session, scan_id)
    resources = session.execute(
        select(DiscoveredResource)
        .where(DiscoveredResource.scan_id == scan_id)
        .order_by(DiscoveredResource.kind.asc(), DiscoveredResource.url.asc())
    ).scalars().all()
    summary = (scan.summary or {}).get("attack_surface") or {}
    technologies = (scan.summary or {}).get("technologies") or []
    return {
        "scan_id": scan.id,
        "target": scan.target_url_display,
        "status": scan.status,
        "summary": summary,
        "technologies": technologies,
        "items": [
            {
                "id": item.id,
                "url": item.url,
                "method": item.method,
                "kind": item.kind,
                "source": item.source,
                "status_code": item.status_code,
                "content_type": item.content_type,
                "auth_required": item.auth_required,
                "sensitive": item.sensitive,
                "tested": item.tested,
                "parameters": item.parameters or [],
                "notes": item.notes,
            }
            for item in resources
        ],
    }


@router.get("/{scan_id}/compare", response_model=ScanComparisonOut)
def compare_scan(
    scan_id: str,
    session: Session = Depends(get_db),
    previous_scan_id: str | None = Query(default=None),
) -> ScanComparisonOut:
    scan = _get_scan_or_404(session, scan_id)
    previous: Scan | None = None
    if previous_scan_id:
        previous = _get_scan_or_404(session, previous_scan_id)
    else:
        previous = session.execute(
            select(Scan)
            .where(
                Scan.target_id == scan.target_id,
                Scan.target_url_display == scan.target_url_display,
                Scan.id != scan.id,
                Scan.status == ScanStatus.COMPLETED,
                Scan.created_at < scan.created_at,
            )
            .order_by(Scan.created_at.desc())
            .limit(1)
        ).scalars().first()

    current_findings = session.execute(
        select(Finding).where(Finding.scan_id == scan.id)
    ).scalars().all()
    previous_findings = (
        session.execute(select(Finding).where(Finding.scan_id == previous.id)).scalars().all()
        if previous
        else []
    )
    return build_comparison(session, scan, previous, current_findings, previous_findings)


@router.get("", response_model=ScanList)
def list_scans(
    session: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    scan_status: ScanStatus | None = Query(default=None, alias="status"),
) -> ScanList:
    stmt = select(Scan)
    count_stmt = select(func.count()).select_from(Scan)
    if scan_status is not None:
        stmt = stmt.where(Scan.status == scan_status)
        count_stmt = count_stmt.where(Scan.status == scan_status)

    total = session.execute(count_stmt).scalar_one()
    scans = (
        session.execute(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    )
    return ScanList(items=[scan_to_out(scan) for scan in scans], total=total)


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, session: Session = Depends(get_db)) -> ScanOut:
    return scan_to_out(_get_scan_or_404(session, scan_id))


@router.post("/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: str, request: Request, session: Session = Depends(get_db)) -> ScanOut:
    scan = _get_scan_or_404(session, scan_id)
    if scan.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}:
        raise HTTPException(
            status_code=409,
            detail=f"Scan is already {scan.status} and cannot be cancelled.",
        )
    try:
        updated = request.app.state.scans.request_cancel(scan_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc
    return scan_to_out(updated)


@router.get("/{scan_id}/findings", response_model=FindingList)
def scan_findings(
    scan_id: str,
    session: Session = Depends(get_db),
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
    _get_scan_or_404(session, scan_id)

    total = session.execute(
        select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)
    ).scalar_one()

    conditions = [Finding.scan_id == scan_id]
    needs_join = False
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

    count_stmt = select(func.count(Finding.id)).select_from(Finding)
    if needs_join:
        count_stmt = count_stmt.outerjoin(AiAnalysis, AiAnalysis.finding_id == Finding.id)
    count_stmt = count_stmt.where(*conditions)
    filtered_total = session.execute(count_stmt).scalar_one()

    stmt = select(Finding).options(selectinload(Finding.analysis), selectinload(Finding.remediation_advice))
    if needs_join:
        stmt = stmt.outerjoin(AiAnalysis, AiAnalysis.finding_id == Finding.id)
    stmt = stmt.where(*conditions)

    if sort == "created":
        stmt = stmt.order_by(Finding.created_at.desc())
    elif sort == "title":
        stmt = stmt.order_by(Finding.title.asc())
    else:
        stmt = stmt.order_by(Finding.severity_rank.asc(), Finding.title.asc())

    findings = session.execute(stmt.limit(limit).offset(offset)).scalars().unique().all()
    return FindingList(
        items=[finding_to_out(finding) for finding in findings],
        total=total,
        filtered_total=filtered_total,
    )


@router.post("/{scan_id}/analyze", status_code=status.HTTP_202_ACCEPTED)
def bulk_analyze(
    scan_id: str,
    payload: BulkAnalysisRequest,
    request: Request,
    session: Session = Depends(get_db),
) -> dict:
    scan = _get_scan_or_404(session, scan_id)

    stmt = select(Finding).where(Finding.scan_id == scan_id)
    if payload.only_pending:
        stmt = stmt.outerjoin(AiAnalysis, AiAnalysis.finding_id == Finding.id).where(AiAnalysis.id.is_(None))
    findings = (
        session.execute(
            stmt.options(selectinload(Finding.analysis), selectinload(Finding.remediation_advice))
            .order_by(Finding.severity_rank.asc())
            .limit(payload.limit)
        )
        .scalars()
        .unique()
        .all()
    )
    ids = [finding.id for finding in findings]
    if not ids:
        return {"queued": 0, "message": "No findings matched the selection."}

    database: Database = request.app.state.db
    service: AnalysisService = request.app.state.analysis
    request.app.state.scans.executor.submit(
        _analyse_batch, database, service, scan_id, ids
    )
    return {"queued": len(ids), "message": f"Queued AI analysis for {len(ids)} finding(s).", "scan": scan.id}


def _analyse_batch(database: Database, service: AnalysisService, scan_id: str, finding_ids: list[str]) -> None:
    completed = 0
    failed = 0
    unavailable = 0
    model = getattr(service.provider, "model", None)
    for finding_id in finding_ids:
        with database.session() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                continue
            payload = finding_to_ai_payload(finding)
        outcome = service.analyse(payload)
        with database.session() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                continue
            persist_analysis(session, finding, outcome)
        if outcome.status == AiStatus.COMPLETED:
            completed += 1
        elif outcome.status == AiStatus.UNAVAILABLE:
            unavailable += 1
        else:
            failed += 1

    with database.session() as session:
        scan = session.get(Scan, scan_id)
        if scan is not None:
            if completed and (failed or unavailable):
                scan.ai_status = AiStatus.PARTIAL
            elif completed:
                scan.ai_status = AiStatus.COMPLETED
            elif unavailable and not failed:
                scan.ai_status = AiStatus.UNAVAILABLE
            elif failed:
                scan.ai_status = AiStatus.FAILED
            scan.ai_model = model


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
def _report_context(session: Session, scan_id: str):
    scan = _get_scan_or_404(session, scan_id)
    findings = (
        session.execute(
            select(Finding)
            .options(selectinload(Finding.analysis), selectinload(Finding.remediation_advice))
            .where(Finding.scan_id == scan_id)
            .order_by(Finding.severity_rank.asc(), Finding.title.asc())
        )
        .scalars()
        .all()
    )
    return scan, findings


@router.get("/{scan_id}/report/html", response_class=HTMLResponse)
def report_html(
    scan_id: str,
    request: Request,
    download: bool = Query(default=False),
    session: Session = Depends(get_db),
) -> HTMLResponse:
    settings = get_app_settings(request)
    scan, findings = _report_context(session, scan_id)
    context = build_report_context(scan, findings, settings)
    html, _path = write_html_report(context, settings, scan.id)
    disposition = "attachment" if download else "inline"
    headers = {
        "Content-Disposition": f'{disposition}; filename="scan-{scan.id[:12]}-report.html"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    return HTMLResponse(content=html, headers=headers)


@router.get("/{scan_id}/report/pdf")
def report_pdf(
    scan_id: str,
    request: Request,
    download: bool = Query(default=True),
    session: Session = Depends(get_db),
) -> Response:
    settings = get_app_settings(request)
    scan, findings = _report_context(session, scan_id)
    context = build_report_context(scan, findings, settings)
    try:
        pdf = build_pdf_report(context, settings, scan.id)
    except Exception as exc:  # pragma: no cover - reportlab failure
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {type(exc).__name__}") from exc
    disposition = "attachment" if download else "inline"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'{disposition}; filename="scan-{scan.id[:12]}-report.pdf"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
