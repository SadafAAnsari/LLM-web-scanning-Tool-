from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import MonitoredTarget, Scan
from ..scanner.scope_guard import ScopeViolation
from ..schemas.monitoring import MonitorCreate, MonitorList, MonitorOut, MonitorUpdate
from .deps import get_db

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])


def _to_out(schedule: MonitoredTarget) -> MonitorOut:
    return MonitorOut(
        id=schedule.id,
        label=schedule.label,
        target_id=schedule.target_id,
        target_url=schedule.target_url,
        mode=schedule.mode,
        frequency=schedule.frequency,
        status=schedule.status,
        authorization_confirmed=schedule.authorization_confirmed,
        authorization_notes=schedule.authorization_notes,
        last_scan_id=schedule.last_scan_id,
        last_run_at=schedule.last_run_at,
        next_run_at=schedule.next_run_at,
        last_error=schedule.last_error,
        created_at=schedule.created_at,
        updated_at=schedule.updated_at,
    )


def _get_or_404(service, schedule_id: str) -> MonitoredTarget:
    schedule = service.get(schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found")
    return schedule


@router.get("", response_model=MonitorList)
def list_schedules(request: Request, session: Session = Depends(get_db)) -> MonitorList:
    schedules = request.app.state.monitoring.list()
    return MonitorList(items=[_to_out(item) for item in schedules], total=len(schedules))


@router.post("", response_model=MonitorOut, status_code=201)
def create_schedule(payload: MonitorCreate, request: Request) -> MonitorOut:
    try:
        schedule = request.app.state.monitoring.create(payload)
    except ScopeViolation as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _to_out(schedule)


@router.get("/{schedule_id}", response_model=MonitorOut)
def get_schedule(schedule_id: str, request: Request) -> MonitorOut:
    return _to_out(_get_or_404(request.app.state.monitoring, schedule_id))


@router.patch("/{schedule_id}", response_model=MonitorOut)
def update_schedule(schedule_id: str, payload: MonitorUpdate, request: Request) -> MonitorOut:
    try:
        schedule = request.app.state.monitoring.update_frequency(
            schedule_id, label=payload.label, frequency=payload.frequency
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _to_out(schedule)


@router.post("/{schedule_id}/pause", response_model=MonitorOut)
def pause_schedule(schedule_id: str, request: Request) -> MonitorOut:
    try:
        schedule = request.app.state.monitoring.set_status(schedule_id, "paused")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _to_out(schedule)


@router.post("/{schedule_id}/resume", response_model=MonitorOut)
def resume_schedule(schedule_id: str, request: Request) -> MonitorOut:
    try:
        schedule = request.app.state.monitoring.set_status(schedule_id, "active")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _to_out(schedule)


@router.post("/{schedule_id}/revoke", response_model=MonitorOut)
def revoke_schedule(schedule_id: str, request: Request) -> MonitorOut:
    try:
        schedule = request.app.state.monitoring.set_status(schedule_id, "revoked")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _to_out(schedule)


@router.delete("/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: str, request: Request) -> None:
    try:
        request.app.state.monitoring.delete(schedule_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc


@router.post("/{schedule_id}/run", response_model=dict)
def run_schedule(schedule_id: str, request: Request) -> dict:
    try:
        scan = request.app.state.monitoring.run_now(schedule_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Monitoring schedule not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if scan is None:
        return {
            "started": False,
            "detail": "Another scan is already running. The schedule will retry on the next tick.",
        }
    return {"started": True, "scan_id": scan.id, "status": scan.status}


@router.get("/{schedule_id}/history", response_model=dict)
def schedule_history(schedule_id: str, request: Request, session: Session = Depends(get_db)) -> dict:
    schedule = _get_or_404(request.app.state.monitoring, schedule_id)
    # ``target_id`` alone is not enough: every custom website shares the
    # "custom" id, so match the stored display URL as well. Otherwise one
    # custom schedule would list scans of a different website.
    conditions = [Scan.target_id == schedule.target_id]
    if schedule.target_url:
        conditions.append(Scan.target_url_display == schedule.target_url)
    scans = session.execute(
        select(Scan)
        .where(*conditions)
        .order_by(Scan.created_at.desc())
        .limit(20)
    ).scalars().all()
    return {
        "schedule_id": schedule.id,
        "items": [
            {
                "id": scan.id,
                "status": scan.status,
                "mode": scan.mode,
                "created_at": scan.created_at.isoformat(),
                "findings_total": (scan.summary or {}).get("total", 0),
                "severity_counts": (scan.summary or {}).get("severity_counts", {}),
            }
            for scan in scans
        ],
    }
