from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from .finding import FindingOut
from .scan import ScanOut, SeverityCounts


class ServiceStatus(BaseModel):
    available: bool
    detail: str | None = None
    url: str | None = None
    model: str | None = None


class HealthOut(BaseModel):
    status: str
    version: str
    timestamp: datetime
    database: ServiceStatus
    ai: ServiceStatus
    zap: ServiceStatus


class TargetOut(BaseModel):
    id: str
    label: str
    description: str
    display_url: str
    internal_url: str
    scope_note: str
    approved_paths: list[str]
    kind: str = "bundled"


class ScanModeOut(BaseModel):
    id: str
    label: str
    description: str
    requires_zap: bool


class LimitsOut(BaseModel):
    max_requests: int
    max_duration_seconds: int
    crawl_depth: int
    max_concurrency: int
    request_timeout_seconds: float


class ConfigOut(BaseModel):
    app_name: str
    version: str
    environment: str
    lab_network_mode: str
    targets: list[TargetOut]
    modes: list[ScanModeOut]
    limits: LimitsOut
    custom_targets_allowed: bool = True
    private_targets_allowed: bool = False
    ai_enabled: bool
    ai_available: bool
    ai_model: str
    ai_provider: str
    ai_detail: str | None = None
    ai_triage_async: bool = True
    zap_configured: bool
    zap_available: bool


class DashboardTotals(BaseModel):
    scans: int
    findings: int
    completed: int
    running: int
    queued: int
    failed: int
    cancelled: int


class DashboardOut(BaseModel):
    totals: DashboardTotals
    severity_counts: SeverityCounts
    severity_by_scan: list[dict[str, Any]] = Field(default_factory=list)
    recent_scans: list[ScanOut]
    latest_scan: ScanOut | None = None
    recent_findings: list[FindingOut] = Field(default_factory=list)
    ai_enabled: bool
    ai_available: bool
    ai_model: str
    ai_detail: str | None = None
    posture_score: float = 100.0
    posture_history: list[dict[str, Any]] = Field(default_factory=list)
    new_count: int = 0
    resolved_count: int = 0
    active_scans: int = 0
    resources_total: int = 0
    monitored_targets: int = 0
