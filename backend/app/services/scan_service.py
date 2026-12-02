"""Scan orchestration.

A scan runs in a bounded thread pool so the API stays responsive. Progress,
stage, status and cancellation state are persisted in the database; an in-memory
event provides fast cancellation checks inside the ZAP polling loop.

Flow (see PROJECT_ARCHITECTURE.md):
validate target -> mark running -> Python checks -> ZAP passive scan ->
normalise -> de-duplicate -> persist scanner findings -> AI triage ->
persist AI analyses -> finalise.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlparse

from sqlalchemy import select

from ..ai.analyzer import AnalysisService
from ..config import Settings
from ..constants import AiStatus, ScanMode, ScanStatus
from ..database import Database
from ..models import DiscoveredResource, Finding, Scan
from ..models.base import utcnow
from ..scanner.custom_checks import TargetUnreachableError, run_custom_checks
from ..scanner.recon import ReconResult, run_recon
from ..scanner.normalizer import (
    UnifiedFinding,
    deduplicate,
    normalize_python_check,
    normalize_zap_alert,
    summarise,
)
from ..scanner.scope_guard import (
    ApprovedTarget,
    ScopeViolation,
    path_in_scope,
    build_custom_target,
    build_targets,
    get_target,
    validate_scan_url,
)
from ..scanner.zap_engine import ScanCancelled, ZapClient, ZapError, ZapUnavailableError
from .analysis_store import persist_analysis
from .audit import record_audit

logger = logging.getLogger(__name__)

AI_TRIAGE_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


class ScanConflictError(RuntimeError):
    """A scan is already queued or running."""


class ScanService:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        analysis_service: AnalysisService,
        zap_factory=None,
    ) -> None:
        self.settings = settings
        self.database = database
        self.analysis_service = analysis_service
        self.targets: dict[str, ApprovedTarget] = build_targets(settings.load_approved_targets())
        self.executor = ThreadPoolExecutor(
            max_workers=max(1, settings.scan_max_concurrency), thread_name_prefix="scan-worker"
        )
        # AI triage is deliberately separate from the scan worker: a slow local
        # model must never keep the scan itself in the "running" state.
        self._ai_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ai-triage")
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._zap_factory = zap_factory or (lambda: ZapClient(settings))

    # ------------------------------------------------------------------
    def list_modes(self) -> list[dict]:
        return [
            {
                "id": ScanMode.PASSIVE,
                "label": "Passive (ZAP crawl + passive rules + Python checks)",
                "description": (
                    "Crawls the authorised target within configured limits, collects ZAP passive "
                    "alerts and runs deterministic HTTP configuration checks. No attack payloads are sent."
                ),
                "requires_zap": True,
            },
            {
                "id": ScanMode.CHECKS_ONLY,
                "label": "Configuration checks only (no ZAP)",
                "description": (
                    "Runs only the deterministic Python checks for security headers, cookies, transport, "
                    "information disclosure, caching and error handling. Useful when ZAP is not running."
                ),
                "requires_zap": False,
            },
        ]

    def target_for(self, target_id: str) -> ApprovedTarget:
        return get_target(self.targets, target_id)

    def internal_url(self, target: ApprovedTarget) -> str:
        return target.internal_url(self.settings.lab_network_mode)

    def create_scan(
        self,
        target_id: str,
        mode: str,
        *,
        target_url: str | None = None,
        authorization_confirmed: bool = False,
        authorization_notes: str | None = None,
        depth: str = "standard",
    ) -> Scan:
        depth = (depth or "standard").strip().lower()
        if depth not in {"standard", "deep"}:
            raise ScopeViolation(
                "Scan depth must be 'standard' or 'deep'.", code="invalid_depth"
            )
        if target_id == "custom":
            if not self.settings.allow_custom_targets:
                raise ScopeViolation(
                    "Custom targets are disabled on this server. Set ALLOW_CUSTOM_TARGETS=true to enable them.",
                    code="custom_targets_disabled",
                )
            if not authorization_confirmed:
                raise ScopeViolation(
                    "You must confirm that you have full authorisation to test this website before a scan starts.",
                    code="authorization_required",
                )
            if not target_url:
                raise ScopeViolation(
                    "A website domain or URL is required for a custom target.",
                    code="missing_target_url",
                )
            target = build_custom_target(
                target_url, allow_private=self.settings.allow_private_targets
            )
            internal_url = target.internal_url(self.settings.lab_network_mode)
            display_url = target.display_url
        else:
            target = self.target_for(target_id)
            internal_url = validate_scan_url(
                self.internal_url(target), target, self.settings.lab_network_mode
            )
            display_url = target.display_url

        authorization = {
            "confirmed": bool(authorization_confirmed),
            "kind": "custom" if target.is_custom else "bundled",
            "confirmed_at": utcnow().isoformat() if authorization_confirmed else None,
            "statement": "operator-attested-full-authorization",
            "notes": (authorization_notes or "").strip() or None,
        }

        with self.database.session() as session:
            active = session.execute(
                select(Scan).where(Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]))
            ).scalars().first()
            if active is not None:
                raise ScanConflictError(
                    f"Scan {active.id} is already {active.status}. Wait for it to finish or cancel it."
                )

            scan = Scan(
                id=uuid.uuid4().hex,
                target_id=target.id,
                target_label=target.label,
                target_url_display=display_url,
                target_url_internal=internal_url,
                mode=str(mode),
                status=ScanStatus.QUEUED,
                stage="Queued",
                progress=0,
                scanner_config=self._scanner_config(
                    target, mode, internal_url, authorization, depth
                ),
                summary={},
                ai_status=AiStatus.PENDING,
            )
            session.add(scan)
            session.flush()
            scan_id = scan.id

        self._cancel_events[scan_id] = threading.Event()
        self.executor.submit(self._run_scan, scan_id)
        return self.get_scan(scan_id)

    def get_scan(self, scan_id: str) -> Scan | None:
        with self.database.session() as session:
            return session.get(Scan, scan_id)

    # ------------------------------------------------------------------
    def _scanner_config(
        self,
        target: ApprovedTarget,
        mode: str,
        internal_url: str,
        authorization: dict | None = None,
        depth: str = "standard",
    ) -> dict:
        deep = depth == "deep"
        return {
            "mode": mode,
            "depth": depth,
            "lab_network_mode": self.settings.lab_network_mode,
            "target_kind": "custom" if target.is_custom else "bundled",
            "allow_private_targets": target.allow_private,
            "display_url": target.display_url,
            "internal_url": internal_url,
            "authorization": authorization or {"confirmed": False},
            "python_checks": {
                "paths": list(target.safe_check_paths),
                "follow_redirects": False,
                "timeout_seconds": self.settings.request_timeout_seconds,
                "max_response_bytes": self.settings.max_response_bytes,
            },
            "zap": {
                "enabled": mode == ScanMode.PASSIVE,
                "base_url": self.settings.zap_base_url,
                "spider_max_children": self.settings.zap_spider_max_children,
                "passive_wait_seconds": self.settings.zap_passive_wait_seconds,
                "active_scan": False,
            },
            "limits": {
                "max_requests": (
                    self.settings.deep_scan_max_requests
                    if deep
                    else self.settings.scan_max_requests
                ),
                "max_duration_seconds": self.settings.scan_max_duration_seconds,
                "crawl_depth": (
                    max(self.settings.scan_crawl_depth, 3)
                    if deep
                    else self.settings.scan_crawl_depth
                ),
                "max_concurrency": (
                    self.settings.deep_max_concurrency
                    if deep
                    else self.settings.scan_max_concurrency
                ),
                "recon_max_pages": (
                    self.settings.deep_recon_max_pages
                    if deep
                    else self.settings.recon_max_pages
                ),
                "recon_max_resources": (
                    self.settings.deep_recon_max_resources
                    if deep
                    else self.settings.recon_max_resources
                ),
            },
            "ai": {
                "enabled": self.settings.ai_enabled,
                "model": self.settings.ollama_model,
                "max_findings": self.settings.ai_max_findings_per_scan,
                "triage_async": self.settings.ai_triage_async,
            },
        }

    # ------------------------------------------------------------------
    def request_cancel(self, scan_id: str) -> Scan:
        with self.database.session() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                raise KeyError(scan_id)
            if scan.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}:
                return scan

            scan.cancel_requested = True
            if scan.status == ScanStatus.QUEUED:
                scan.status = ScanStatus.CANCELLED
                scan.stage = "Cancelled before start"
                scan.finished_at = utcnow()

        event = self._cancel_events.get(scan_id)
        if event is not None:
            event.set()
        return self.get_scan(scan_id)

    # ------------------------------------------------------------------
    def _update(self, scan_id: str, **fields) -> None:
        with self.database.session() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return
            for key, value in fields.items():
                setattr(scan, key, value)

    def _progress(self, scan_id: str, progress: int, stage: str) -> None:
        self._update(scan_id, progress=max(0, min(100, progress)), stage=stage)

    def _is_cancelled(self, scan_id: str) -> bool:
        event = self._cancel_events.get(scan_id)
        if event is not None and event.is_set():
            return True
        with self.database.session() as session:
            scan = session.get(Scan, scan_id)
            return bool(scan and scan.cancel_requested)

    # ------------------------------------------------------------------
    def _run_scan(self, scan_id: str) -> None:
        started = utcnow()
        # A single wall-clock budget covers checks, reconnaissance and ZAP. AI
        # triage runs afterwards in its own executor and is therefore not part
        # of the scan's runtime.
        deadline = time.monotonic() + max(10, self.settings.scan_max_duration_seconds)
        self._update(
            scan_id,
            status=ScanStatus.RUNNING,
            started_at=started,
            progress=5,
            stage="Validating scope",
        )

        try:
            with self.database.session() as session:
                scan = session.get(Scan, scan_id)
                if scan is None:
                    return
                if scan.target_id == "custom":
                    target = build_custom_target(
                        scan.target_url_display, allow_private=self.settings.allow_private_targets
                    )
                else:
                    target = self.target_for(scan.target_id)
                mode = scan.mode
                internal_url = scan.target_url_internal
                depth = str((scan.scanner_config or {}).get("depth") or "standard")

            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled by operator")

            validate_scan_url(internal_url, target, self.settings.lab_network_mode)

            # ---------------- Python configuration checks ---------------
            self._progress(scan_id, 12, "Running Python configuration checks")
            python_checks = run_custom_checks(
                target,
                self.settings.lab_network_mode,
                self.settings,
                deadline=deadline,
                depth=depth,
            )
            self._progress(scan_id, 22, f"Python checks produced {len(python_checks)} observations")

            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled by operator")

            # ---------------- Passive reconnaissance --------------------
            recon = ReconResult()
            if self.settings.recon_enabled and self.settings.environment != "test":
                self._progress(
                    scan_id,
                    25,
                    "Mapping attack surface (deep reconnaissance)"
                    if depth == "deep"
                    else "Mapping attack surface (passive reconnaissance)",
                )
                try:
                    recon = run_recon(
                        target,
                        self.settings.lab_network_mode,
                        self.settings,
                        deadline=deadline,
                        depth=depth,
                    )
                    self._progress(
                        scan_id,
                        30,
                        f"Attack surface: {len(recon.resources)} resources, "
                        f"{len(recon.technologies)} technologies",
                    )
                except (ScopeViolation, TargetUnreachableError) as exc:
                    recon.warnings.append(f"Reconnaissance skipped: {exc}")
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning("Reconnaissance failed for scan %s: %s", scan_id, exc)
                    recon.warnings.append(f"Reconnaissance failed ({type(exc).__name__}); results are partial.")

            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled by operator")

            # ---------------- ZAP passive scan --------------------------
            zap_alerts: list[dict] = []
            warnings: list[str] = []
            zap_version: str | None = None

            if mode == ScanMode.PASSIVE:
                self._progress(scan_id, 30, "Connecting to OWASP ZAP")
                client = self._zap_factory()
                try:
                    result = client.run_passive_scan(
                        internal_url,
                        cancel_check=lambda: self._is_cancelled(scan_id),
                        progress=lambda pct, stage: self._progress(scan_id, pct, stage),
                        extra_deadline=deadline,
                    )
                except ZapUnavailableError as exc:
                    self._fail(
                        scan_id,
                        f"OWASP ZAP is unavailable, so the passive scan could not run. {exc} "
                        "No findings were stored for this attempt. Start the ZAP service, or use the "
                        "'Configuration checks only' mode which does not require ZAP.",
                        started,
                    )
                    return
                except ScanCancelled:
                    raise
                except ZapError as exc:
                    warnings.append(f"ZAP reported an error; results may be incomplete: {exc}")
                    result = None

                if result is not None:
                    zap_alerts = self._filter_zap_alerts(result.alerts, target)
                    warnings.extend(result.warnings)
                    zap_version = result.version

            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled by operator")

            # ---------------- Normalise + de-duplicate ------------------
            self._progress(scan_id, 85, "Normalising and de-duplicating findings")
            unified: list[UnifiedFinding] = [normalize_python_check(item) for item in python_checks]
            for alert in zap_alerts:
                unified.extend(normalize_zap_alert(alert))
            findings = deduplicate(unified)

            summary = summarise(findings)
            summary["zap"] = {
                "alerts_received": len(zap_alerts),
                "version": zap_version,
                "passive_only": True,
            }
            summary["checks"] = {
                "python_paths": len(target.safe_check_paths),
                "python_observations": len(python_checks),
            }
            summary["attack_surface"] = recon.summary()
            summary["technologies"] = [item.to_dict() for item in recon.technologies]
            warnings.extend(recon.warnings)

            ids = self._persist_findings(scan_id, findings)
            self._persist_resources(scan_id, recon, target)
            summary["ai"] = {"status": AiStatus.PENDING, "analysed": 0}
            self._update(
                scan_id,
                summary=summary,
                progress=88,
                stage=f"Stored {len(findings)} unique findings",
                warning_message=" ".join(warnings) if warnings else None,
            )

            # ---------------- AI triage --------------------------------
            # The scan is only "running" for checks/recon/ZAP. A small CPU model
            # can take tens of seconds per finding, so triage runs after the
            # scan completes unless synchronous mode is explicitly configured.
            background_ai = self.settings.ai_triage_async and bool(ids)
            if background_ai:
                summary["ai"] = {
                    "status": AiStatus.PENDING,
                    "analysed": 0,
                    "background": True,
                }
                self._update(scan_id, summary=summary, ai_status=AiStatus.PENDING)
            else:
                self._triage_with_ai(scan_id, ids, summary)

            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled by operator")

            self._update(
                scan_id,
                status=ScanStatus.COMPLETED,
                progress=100,
                stage="Completed; AI triage continues in the background"
                if background_ai
                else "Completed",
                finished_at=utcnow(),
            )
            logger.info("Scan %s completed with %d findings", scan_id, len(findings))
            record_audit(
                self.database,
                "scan.completed",
                scan_id=scan_id,
                detail={
                    "target": internal_url,
                    "findings": len(findings),
                    "resources": len(recon.resources),
                    "mode": str(mode),
                    "ai_triage": "background" if background_ai else "inline",
                },
            )

            if background_ai:
                self._ai_executor.submit(self._run_background_triage, scan_id, ids, summary)

        except ScanCancelled as exc:
            logger.info("Scan %s cancelled: %s", scan_id, exc)
            self._update(
                scan_id,
                status=ScanStatus.CANCELLED,
                stage="Cancelled",
                finished_at=utcnow(),
                error_message="Scan cancelled by the operator. Partial results (if any) are preserved.",
            )
            record_audit(self.database, "scan.cancelled", scan_id=scan_id)
        except TargetUnreachableError as exc:
            self._fail(scan_id, str(exc), started)
        except ScopeViolation as exc:
            self._fail(scan_id, f"Scope validation failed: {exc.message}", started)
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("Scan %s failed unexpectedly", scan_id)
            self._fail(scan_id, f"Unexpected scanner error ({type(exc).__name__}): {exc}", started)
        finally:
            self._cancel_events.pop(scan_id, None)

    # ------------------------------------------------------------------
    def _filter_zap_alerts(self, alerts: list[dict], target: ApprovedTarget) -> list[dict]:
        """Defence in depth: drop any alert whose instance is outside the target hosts."""
        allowed_hosts = set(target.allowed_hosts)
        kept: list[dict] = []
        for alert in alerts:
            instances = alert.get("instances") or []
            if not instances:
                kept.append(alert)
                continue
            in_scope = []
            for instance in instances:
                uri = str(instance.get("uri") or instance.get("url") or "")
                parsed_uri = urlparse(uri)
                host = (parsed_uri.hostname or "").lower()
                path = parsed_uri.path or "/"
                try:
                    port = parsed_uri.port
                except ValueError:
                    continue
                effective_port = port if port is not None else (443 if parsed_uri.scheme == "https" else 80)
                if (
                    host in allowed_hosts
                    and effective_port == target.allowed_port
                    and path_in_scope(path, target.allowed_path_prefixes)
                ):
                    in_scope.append(instance)
            if in_scope:
                filtered = dict(alert)
                filtered["instances"] = in_scope
                kept.append(filtered)
        return kept

    # ------------------------------------------------------------------
    def _persist_resources(self, scan_id: str, recon: ReconResult, target: ApprovedTarget) -> None:
        """Store discovered resources, marking the paths the scanner tested."""
        if not recon.resources:
            return
        safe_paths = {
            (urlparse(path if path.startswith("/") else "/" + path).path or "/")
            for path in target.safe_check_paths
        }
        with self.database.session() as session:
            for item in recon.resources:
                row = item.to_row()
                path = urlparse(row["url"]).path or "/"
                tested = row["method"] == "GET" and path in safe_paths
                session.add(
                    DiscoveredResource(
                        id=uuid.uuid4().hex,
                        scan_id=scan_id,
                        url=row["url"],
                        method=row["method"],
                        kind=row["kind"],
                        source=row["source"],
                        status_code=row["status_code"],
                        content_type=row["content_type"],
                        auth_required=row["auth_required"],
                        sensitive=row["sensitive"],
                        tested=tested,
                        parameters=row["parameters"],
                        notes=row["notes"],
                    )
                )

    # ------------------------------------------------------------------
    def _persist_findings(self, scan_id: str, findings: list[UnifiedFinding]) -> list[tuple[str, dict]]:
        """Store findings and return (finding_id, ai_payload) pairs."""
        stored: list[tuple[str, dict]] = []
        with self.database.session() as session:
            for item in findings:
                finding = Finding(
                    id=uuid.uuid4().hex,
                    scan_id=scan_id,
                    source=item.source,
                    rule_id=item.rule_id,
                    title=item.title,
                    category=item.category,
                    endpoint=item.endpoint,
                    method=item.method,
                    parameter=item.parameter,
                    attack=item.attack,
                    severity=item.severity,
                    severity_rank=item.severity_rank,
                    confidence=item.confidence,
                    evidence=item.evidence,
                    description=item.description,
                    remediation=item.remediation,
                    reference_url=item.reference_url,
                    cwe_id=item.cwe_id,
                    wasc_id=item.wasc_id,
                    zap_plugin_id=item.zap_plugin_id,
                    dedup_hash=item.dedup_hash,
                )
                session.add(finding)
                session.flush()
                stored.append(
                    (
                        finding.id,
                        {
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
                        },
                    )
                )
        return stored

    def _triage_with_ai(
        self,
        scan_id: str,
        stored: list[tuple[str, dict]],
        summary: dict,
        *,
        background: bool = False,
    ) -> None:
        max_findings = max(0, self.settings.ai_max_findings_per_scan)
        if not stored or not self.settings.ai_enabled or max_findings == 0:
            status = AiStatus.DISABLED if not self.settings.ai_enabled else AiStatus.SKIPPED
            summary["ai"] = {"status": status, "analysed": 0}
            self._update(scan_id, summary=summary, ai_status=status)
            return

        availability = self.analysis_service.availability()
        if not availability.available or not availability.model_present:
            summary["ai"] = {
                "status": AiStatus.UNAVAILABLE,
                "analysed": 0,
                "detail": availability.detail,
            }
            self._update(
                scan_id,
                summary=summary,
                ai_status=AiStatus.UNAVAILABLE,
                warning_message=(
                    (availability.detail or "AI analysis unavailable.")
                    + " Conventional scanner findings are unaffected."
                ),
            )
            return

        ordered = sorted(stored, key=lambda pair: AI_TRIAGE_ORDER.get(pair[1]["severity"], 4))[:max_findings]
        completed = 0
        failed = 0
        unavailable = 0
        model = getattr(self.analysis_service.provider, "model", None)

        for index, (finding_id, payload) in enumerate(ordered, start=1):
            if self._is_cancelled(scan_id):
                raise ScanCancelled("Scan cancelled during AI triage")
            if not background:
                self._progress(
                    scan_id,
                    88 + int(11 * (index - 1) / max(1, len(ordered))),
                    f"AI triage {index}/{len(ordered)} (local model)",
                )
            outcome = self.analysis_service.analyse(payload)
            with self.database.session() as session:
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

        if completed and (failed or unavailable):
            status = AiStatus.PARTIAL
        elif completed:
            status = AiStatus.COMPLETED
        elif unavailable and not failed:
            status = AiStatus.UNAVAILABLE
        else:
            status = AiStatus.FAILED

        summary["ai"] = {
            "status": status,
            "analysed": completed,
            "failed": failed,
            "unavailable": unavailable,
            "skipped_due_to_limit": max(0, len(stored) - len(ordered)),
            "model": model,
        }
        self._update(scan_id, summary=summary, ai_status=status, ai_model=model)

    # ------------------------------------------------------------------
    def _run_background_triage(
        self, scan_id: str, stored: list[tuple[str, dict]], summary: dict
    ) -> None:
        """Finish AI triage without touching the completed scan's progress."""
        try:
            self._triage_with_ai(scan_id, stored, summary, background=True)
        except ScanCancelled:
            logger.info("Background AI triage for scan %s was cancelled", scan_id)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Background AI triage failed for scan %s", scan_id)
            self._update(scan_id, ai_status=AiStatus.FAILED)
        finally:
            current = self.get_scan(scan_id)
            if current is not None and current.status == ScanStatus.COMPLETED:
                self._update(scan_id, stage="Completed")

    # ------------------------------------------------------------------
    def _fail(self, scan_id: str, message: str, started: datetime) -> None:
        self._update(
            scan_id,
            status=ScanStatus.FAILED,
            stage="Failed",
            error_message=message[:2000],
            finished_at=utcnow(),
        )
        record_audit(self.database, "scan.failed", scan_id=scan_id, detail={"reason": message[:300]})
        logger.warning("Scan %s failed: %s", scan_id, message)

    def shutdown(self) -> None:
        for event in self._cancel_events.values():
            event.set()
        self.executor.shutdown(wait=False, cancel_futures=True)
        self._ai_executor.shutdown(wait=False, cancel_futures=True)
