from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, selectinload

from ..constants import AiStatus, ScanStatus
from ..models import AuditLog, DiscoveredResource, Finding, MonitoredTarget, Scan
from ..schemas.scan import SeverityCounts
from ..schemas.system import (
    ConfigOut,
    DashboardOut,
    DashboardTotals,
    HealthOut,
    LimitsOut,
    ScanModeOut,
    ServiceStatus,
    TargetOut,
)
from ..services.availability import check_ai, check_zap
from ..services.monitoring import compare_findings
from ..services.posture import posture_score
from ..services.serializers import finding_to_out, scan_to_out
from .deps import get_app_settings, get_db

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health", response_model=HealthOut)
def health(request: Request, session: Session = Depends(get_db)) -> HealthOut:
    settings = get_app_settings(request)
    try:
        session.execute(text("SELECT 1"))
        database = ServiceStatus(available=True, detail="SQLite session OK")
    except Exception as exc:  # pragma: no cover - only on a broken database
        database = ServiceStatus(available=False, detail=f"Database error: {type(exc).__name__}")

    ai = check_ai(request.app.state.analysis, settings)
    zap = check_zap(settings)

    return HealthOut(
        status="ok" if database.available else "degraded",
        version=request.app.version,
        timestamp=datetime.now(),
        database=database,
        ai=ai,
        zap=zap,
    )


@router.get("/config", response_model=ConfigOut)
def configuration(request: Request) -> ConfigOut:
    settings = get_app_settings(request)
    scan_service = request.app.state.scans
    ai = check_ai(request.app.state.analysis, settings)
    zap = check_zap(settings)

    targets = []
    for target in scan_service.targets.values():
        targets.append(
            TargetOut(
                id=target.id,
                label=target.label,
                description=target.description,
                display_url=target.display_url,
                internal_url=target.internal_url(settings.lab_network_mode),
                scope_note=target.notes,
                approved_paths=list(target.safe_check_paths),
                kind="custom" if target.is_custom else "bundled",
            )
        )

    return ConfigOut(
        app_name=settings.app_name,
        version=request.app.version,
        environment=settings.environment,
        lab_network_mode=settings.lab_network_mode,
        targets=targets,
        modes=[ScanModeOut(**mode) for mode in scan_service.list_modes()],
        limits=LimitsOut(
            max_requests=settings.scan_max_requests,
            max_duration_seconds=settings.scan_max_duration_seconds,
            crawl_depth=settings.scan_crawl_depth,
            max_concurrency=settings.scan_max_concurrency,
            request_timeout_seconds=settings.request_timeout_seconds,
        ),
        custom_targets_allowed=settings.allow_custom_targets,
        private_targets_allowed=settings.allow_private_targets,
        ai_enabled=settings.ai_enabled,
        ai_available=ai.available,
        ai_model=settings.ollama_model,
        ai_provider=getattr(request.app.state.analysis.provider, "name", "unknown"),
        ai_detail=ai.detail,
        ai_triage_async=settings.ai_triage_async,
        zap_configured=bool(settings.zap_api_key),
        zap_available=zap.available,
    )


@router.get("/dashboard", response_model=DashboardOut)
def dashboard(request: Request, session: Session = Depends(get_db)) -> DashboardOut:
    settings = get_app_settings(request)

    status_rows = session.execute(select(Scan.status, func.count()).group_by(Scan.status)).all()
    status_counts = {row[0]: row[1] for row in status_rows}

    finding_total = session.execute(select(func.count()).select_from(Finding)).scalar_one()
    severity_rows = session.execute(select(Finding.severity, func.count()).group_by(Finding.severity)).all()
    severity_map = {row[0]: row[1] for row in severity_rows}

    recent_scans = (
        session.execute(select(Scan).order_by(Scan.created_at.desc()).limit(8)).scalars().all()
    )
    latest = recent_scans[0] if recent_scans else None

    latest_summary = latest.summary or {} if latest else {}

    recent_findings = (
        session.execute(
            select(Finding)
            .options(selectinload(Finding.analysis), selectinload(Finding.remediation_advice))
            .order_by(Finding.created_at.desc(), Finding.severity_rank.asc())
            .limit(8)
        )
        .scalars()
        .all()
    )

    severity_by_scan = []
    for scan in recent_scans[:6]:
        summary = scan.summary or {}
        by_severity = summary.get("by_severity") or {}
        severity_by_scan.append(
            {
                "scan_id": scan.id,
                "short_id": scan.id[:8],
                "target_label": scan.target_label,
                "created_at": scan.created_at.isoformat(),
                "status": scan.status,
                "Critical": int(by_severity.get("Critical", 0)),
                "High": int(by_severity.get("High", 0)),
                "Medium": int(by_severity.get("Medium", 0)),
                "Low": int(by_severity.get("Low", 0)),
                "Informational": int(by_severity.get("Informational", 0)),
                "total": int(summary.get("total", 0)),
            }
        )

    ai = check_ai(request.app.state.analysis, settings)

    completed_scans = (
        session.execute(
            select(Scan)
            .where(Scan.status == ScanStatus.COMPLETED)
            .order_by(Scan.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )

    posture_history = []
    for scan in reversed(completed_scans):
        by_severity = (scan.summary or {}).get("by_severity") or {}
        posture_history.append(
            {
                "scan_id": scan.id,
                "short_id": scan.id[:8],
                "created_at": scan.created_at.isoformat(),
                "target": scan.target_label,
                "score": posture_score(by_severity),
                "findings": int((scan.summary or {}).get("total", 0)),
            }
        )
    latest_completed = completed_scans[0] if completed_scans else None
    current_score = posture_score(severity_map)
    new_count = 0
    resolved_count = 0
    if latest_completed is not None:
        previous_completed = session.execute(
            select(Scan)
            .where(
                Scan.status == ScanStatus.COMPLETED,
                Scan.target_id == latest_completed.target_id,
                Scan.target_url_display == latest_completed.target_url_display,
                Scan.created_at < latest_completed.created_at,
            )
            .order_by(Scan.created_at.desc())
            .limit(1)
        ).scalars().first()
        if previous_completed is not None:
            current_findings = session.execute(
                select(Finding).where(Finding.scan_id == latest_completed.id)
            ).scalars().all()
            previous_findings = session.execute(
                select(Finding).where(Finding.scan_id == previous_completed.id)
            ).scalars().all()
            diff = compare_findings(current_findings, previous_findings)
            new_count = len(diff["new"])
            resolved_count = len(diff["resolved"])

    resources_total = session.execute(select(func.count()).select_from(DiscoveredResource)).scalar_one()
    monitored_targets = session.execute(
        select(func.count()).select_from(MonitoredTarget).where(MonitoredTarget.status == "active")
    ).scalar_one()

    return DashboardOut(
        totals=DashboardTotals(
            scans=sum(status_counts.values()),
            findings=finding_total,
            completed=status_counts.get(ScanStatus.COMPLETED, 0),
            running=status_counts.get(ScanStatus.RUNNING, 0),
            queued=status_counts.get(ScanStatus.QUEUED, 0),
            failed=status_counts.get(ScanStatus.FAILED, 0),
            cancelled=status_counts.get(ScanStatus.CANCELLED, 0),
        ),
        severity_counts=SeverityCounts(
            critical=severity_map.get("Critical", 0),
            high=severity_map.get("High", 0),
            medium=severity_map.get("Medium", 0),
            low=severity_map.get("Low", 0),
            informational=severity_map.get("Informational", 0),
            total=finding_total,
        ),
        severity_by_scan=severity_by_scan,
        recent_scans=[scan_to_out(scan) for scan in recent_scans],
        latest_scan=scan_to_out(latest) if latest else None,
        recent_findings=[finding_to_out(finding) for finding in recent_findings],
        ai_enabled=settings.ai_enabled,
        ai_available=ai.available,
        ai_model=settings.ollama_model,
        ai_detail=ai.detail if not ai.available else latest_summary.get("ai", {}).get("detail"),
        posture_score=current_score,
        posture_history=posture_history,
        new_count=new_count,
        resolved_count=resolved_count,
        active_scans=status_counts.get(ScanStatus.RUNNING, 0) + status_counts.get(ScanStatus.QUEUED, 0),
        resources_total=resources_total,
        monitored_targets=monitored_targets,
    )


@router.get("/audit")
def audit_log(
    session: Session = Depends(get_db),
    limit: int = 100,
    event: str | None = None,
) -> dict:
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(max(1, min(limit, 500)))
    if event:
        stmt = stmt.where(AuditLog.event == event)
    items = session.execute(stmt).scalars().all()
    return {
        "items": [
            {
                "id": item.id,
                "created_at": item.created_at.isoformat(),
                "event": item.event,
                "actor": item.actor,
                "target": item.target,
                "scan_id": item.scan_id,
                "detail": item.detail or {},
            }
            for item in items
        ],
        "total": len(items),
    }


@router.get("/settings")
def effective_settings(request: Request) -> dict:
    settings = get_app_settings(request)
    return {
        "app_name": settings.app_name,
        "app_full_name": settings.app_full_name,
        "environment": settings.environment,
        "version": request.app.version,
        "scope": {
            "allow_custom_targets": settings.allow_custom_targets,
            "allow_private_targets": settings.allow_private_targets,
            "custom_targets_allowed": settings.allow_custom_targets,
            "lab_network_mode": settings.lab_network_mode,
            "max_requests": settings.scan_max_requests,
            "max_duration_seconds": settings.scan_max_duration_seconds,
            "crawl_depth": settings.scan_crawl_depth,
            "request_timeout_seconds": settings.request_timeout_seconds,
        },
        "recon": {
            "enabled": settings.recon_enabled,
            "max_pages": settings.recon_max_pages,
            "max_resources": settings.recon_max_resources,
        },
        "monitoring": {
            "enabled": settings.monitoring_enabled,
            "poll_seconds": settings.monitoring_poll_seconds,
            "max_schedules": settings.monitoring_max_schedules,
        },
        "ai": {
            "enabled": settings.ai_enabled,
            "provider": getattr(request.app.state.analysis.provider, "name", "unknown"),
            "model": settings.ollama_model,
            "max_findings_per_scan": settings.ai_max_findings_per_scan,
            "triage_async": settings.ai_triage_async,
        },
        "reports": {
            "author": settings.report_author,
            "organisation": settings.report_organisation,
        },
        "secrets_note": "Secrets are read from the server environment and are never returned by the API.",
    }
