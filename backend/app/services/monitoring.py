"""Continuous security monitoring.

Schedules are explicit, authorised records. A background thread wakes on a
configurable interval and starts due scans through the normal, fully validated
scan service, so scope, DNS, metadata and authorisation controls are never
bypassed. Revoking a schedule stops all future runs; history is preserved.

Only one scan may run at a time in this application. If a scheduled run is due
while another scan is active, it is retried on the next tick rather than
queued twice.
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select

from ..config import Settings
from ..constants import ScanStatus
from ..database import Database
from ..models import MonitoredTarget, Scan
from ..models.base import utcnow
from ..scanner.scope_guard import ScopeViolation, build_custom_target
from ..schemas.monitoring import FindingComparison, MonitorCreate, ScanComparisonOut
from .audit import record_audit
from .posture import posture_score
from .scan_service import ScanConflictError, ScanService

logger = logging.getLogger(__name__)

FREQUENCY_DAYS = {"daily": 1, "weekly": 7, "monthly": 30}


def _next_run(frequency: str, from_time: datetime | None = None) -> datetime | None:
    days = FREQUENCY_DAYS.get(frequency)
    if days is None:
        return None
    return (from_time or utcnow()) + timedelta(days=days)


def compare_findings(
    current: list,
    previous: list | None,
) -> dict:
    """Compare findings by a stable identity, not by the evidence-bearing dedup hash."""

    def key(finding) -> tuple[str, str, str, str]:
        return (
            str(finding.source or ""),
            str(finding.rule_id or ""),
            str(finding.endpoint or ""),
            str(finding.parameter or ""),
        )

    def row(finding, *, previous_severity: str | None = None) -> FindingComparison:
        return FindingComparison(
            key="|".join(key(finding)),
            rule_id=finding.rule_id,
            title=finding.title,
            severity=previous_severity or finding.severity,
            endpoint=finding.endpoint,
            parameter=finding.parameter,
            source=finding.source,
            previous_severity=previous_severity,
            current_severity=finding.severity if previous_severity is not None else None,
        )

    current_map = {key(item): item for item in current}
    previous_map = {key(item): item for item in (previous or [])}

    new = [row(item) for k, item in current_map.items() if k not in previous_map]
    resolved = [row(item) for k, item in previous_map.items() if k not in current_map]
    persistent = [row(item) for k, item in current_map.items() if k in previous_map]
    severity_changes = []
    for k, item in current_map.items():
        if k in previous_map and previous_map[k].severity != item.severity:
            severity_changes.append(row(item, previous_severity=previous_map[k].severity))
    return {
        "new": new,
        "resolved": resolved,
        "persistent": persistent,
        "severity_changes": severity_changes,
    }


class MonitoringService:
    def __init__(self, settings: Settings, database: Database, scan_service: ScanService) -> None:
        self.settings = settings
        self.database = database
        self.scan_service = scan_service
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def start(self) -> None:
        if not self.settings.monitoring_enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="monitor-scheduler", daemon=True)
        self._thread.start()
        logger.info("Continuous monitoring scheduler started")

    def shutdown(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2)
        self._thread = None

    def _loop(self) -> None:
        interval = max(10, self.settings.monitoring_poll_seconds)
        while not self._stop.wait(interval):
            try:
                self.run_due()
            except Exception:  # pragma: no cover - defensive
                logger.exception("Monitoring scheduler tick failed")

    # ------------------------------------------------------------------
    def create(self, payload: MonitorCreate) -> MonitoredTarget:
        if not payload.authorization_confirmed:
            raise ScopeViolation(
                "Recurring monitoring requires the same explicit authorisation attestation as a scan.",
                code="authorization_required",
            )
        if payload.target_id == "custom":
            if not payload.target_url:
                raise ScopeViolation("A target URL is required for custom monitoring.", code="missing_target_url")
            target = build_custom_target(
                payload.target_url, allow_private=self.settings.allow_private_targets
            )
            display = target.display_url
        else:
            target = self.scan_service.target_for(payload.target_id)
            display = target.display_url

        with self.database.session() as session:
            existing = session.execute(select(MonitoredTarget)).scalars().all()
            if len(existing) >= self.settings.monitoring_max_schedules:
                raise ValueError("The maximum number of monitoring schedules has been reached.")
            schedule = MonitoredTarget(
                id=uuid.uuid4().hex,
                label=payload.label.strip(),
                target_id=payload.target_id,
                # Store the validated display URL for every target kind. For a
                # bundled target the request-supplied URL is ignored; for a
                # custom target this is the normalised origin, which is what a
                # scan records and what the history filter compares against.
                target_url=display,
                mode=payload.mode,
                frequency=payload.frequency,
                status="active",
                authorization_confirmed=True,
                authorization_notes=(payload.authorization_notes or "").strip() or None,
                next_run_at=_next_run(payload.frequency),
            )
            session.add(schedule)
            session.flush()
            result_id = schedule.id
        record_audit(
            self.database,
            "monitoring.created",
            target=display,
            detail={"schedule_id": result_id, "frequency": payload.frequency, "mode": payload.mode},
        )
        return self._get(result_id)

    def list(self) -> list[MonitoredTarget]:
        with self.database.session() as session:
            return list(
                session.execute(select(MonitoredTarget).order_by(MonitoredTarget.created_at.desc()))
                .scalars()
                .all()
            )

    def _get(self, schedule_id: str) -> MonitoredTarget:
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is None:
                raise KeyError(schedule_id)
            session.expunge(schedule)
            return schedule

    def get(self, schedule_id: str) -> MonitoredTarget | None:
        try:
            return self._get(schedule_id)
        except KeyError:
            return None

    def update_frequency(self, schedule_id: str, *, label: str | None, frequency: str | None) -> MonitoredTarget:
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is None:
                raise KeyError(schedule_id)
            if schedule.status == "revoked":
                raise ValueError("A revoked schedule cannot be edited.")
            if label is not None:
                schedule.label = label.strip()
            if frequency is not None:
                schedule.frequency = frequency
                schedule.next_run_at = _next_run(frequency) if schedule.status == "active" else None
            schedule.updated_at = utcnow()
            session.flush()
        return self._get(schedule_id)

    def set_status(self, schedule_id: str, status: str) -> MonitoredTarget:
        if status not in {"active", "paused", "revoked"}:
            raise ValueError("Unsupported monitoring status")
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is None:
                raise KeyError(schedule_id)
            if schedule.status == "revoked" and status != "revoked":
                raise ValueError("A revoked schedule cannot be resumed.")
            schedule.status = status
            schedule.updated_at = utcnow()
            schedule.next_run_at = _next_run(schedule.frequency) if status == "active" else None
            session.flush()
        record_audit(
            self.database,
            f"monitoring.{status}",
            target=schedule_id,
            detail={"schedule_id": schedule_id},
        )
        return self._get(schedule_id)

    def delete(self, schedule_id: str) -> None:
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is None:
                raise KeyError(schedule_id)
            session.delete(schedule)
        record_audit(self.database, "monitoring.deleted", detail={"schedule_id": schedule_id})

    # ------------------------------------------------------------------
    def _trigger(self, schedule: MonitoredTarget) -> Scan | None:
        try:
            scan = self.scan_service.create_scan(
                schedule.target_id,
                schedule.mode,
                target_url=schedule.target_url,
                authorization_confirmed=schedule.authorization_confirmed,
                authorization_notes=f"Scheduled monitoring: {schedule.label}",
            )
        except ScanConflictError:
            # Another scan is running; try again on the next tick.
            return None
        except ScopeViolation as exc:
            self._record_error(schedule.id, f"Scope validation failed: {exc.message}")
            self._advance(schedule.id, scan_id=None, error=f"Scope validation failed: {exc.message}")
            return None
        except Exception as exc:
            logger.exception("Scheduled scan failed to start for %s", schedule.id)
            self._advance(schedule.id, scan_id=None, error=f"{type(exc).__name__}: {exc}"[:1000])
            return None

        self._advance(schedule.id, scan_id=scan.id, error=None)
        record_audit(
            self.database,
            "monitoring.scan_started",
            target=schedule.target_url,
            scan_id=scan.id,
            detail={"schedule_id": schedule.id},
        )
        return scan

    def _record_error(self, schedule_id: str, message: str) -> None:
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is not None:
                schedule.last_error = message[:1000]

    def _advance(self, schedule_id: str, *, scan_id: str | None, error: str | None) -> None:
        with self.database.session() as session:
            schedule = session.get(MonitoredTarget, schedule_id)
            if schedule is None:
                return
            schedule.last_run_at = utcnow()
            schedule.last_scan_id = scan_id or schedule.last_scan_id
            schedule.last_error = (error or "")[:1000] or None
            schedule.next_run_at = (
                _next_run(schedule.frequency) if schedule.status == "active" else None
            )
            schedule.updated_at = utcnow()

    def run_now(self, schedule_id: str) -> Scan | None:
        schedule = self.get(schedule_id)
        if schedule is None:
            raise KeyError(schedule_id)
        if schedule.status != "active":
            raise ValueError("Only an active schedule can run now.")
        return self._trigger(schedule)

    def run_due(self) -> list[str]:
        now = utcnow()
        with self.database.session() as session:
            due_ids = list(
                session.execute(
                    select(MonitoredTarget.id).where(
                        MonitoredTarget.status == "active",
                        MonitoredTarget.next_run_at.is_not(None),
                        MonitoredTarget.next_run_at <= now,
                    )
                ).scalars()
            )
            # A scan already running means this tick is busy; do not start more.
            active = session.execute(
                select(Scan).where(Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]))
            ).scalars().first()
            if active is not None or not due_ids:
                return []
        schedule = self.get(due_ids[0])
        if schedule is None:
            return []
        scan = self._trigger(schedule)
        # One schedule per tick; the scan service runs one scan at a time.
        return [scan.id] if scan is not None else []


def build_comparison(
    session,
    scan: Scan,
    previous: Scan | None,
    current_findings: list,
    previous_findings: list,
) -> ScanComparisonOut:
    diff = compare_findings(current_findings, previous_findings if previous else None)
    current_counts = _severity_counts(current_findings)
    previous_counts = _severity_counts(previous_findings) if previous else None
    return ScanComparisonOut(
        scan_id=scan.id,
        previous_scan_id=previous.id if previous else None,
        target=scan.target_url_display,
        current_findings=len(current_findings),
        previous_findings=len(previous_findings) if previous else None,
        new_count=len(diff["new"]),
        resolved_count=len(diff["resolved"]),
        persistent_count=len(diff["persistent"]),
        new=diff["new"],
        resolved=diff["resolved"],
        persistent=diff["persistent"],
        severity_changes=diff["severity_changes"],
        posture_delta=(
            round(posture_score(current_counts) - posture_score(previous_counts), 1)
            if previous_counts is not None
            else None
        ),
        generated_at=utcnow(),
    )


def _severity_counts(findings: list) -> dict[str, int]:
    counts = {name: 0 for name in ("Critical", "High", "Medium", "Low", "Informational")}
    for finding in findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


__all__ = ["MonitoringService", "build_comparison", "compare_findings"]
