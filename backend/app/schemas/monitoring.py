from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Frequency = Literal["daily", "weekly", "monthly", "manual"]
MonitorStatus = Literal["active", "paused", "revoked"]


class MonitorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=200)
    target_id: str = Field(min_length=1, max_length=64)
    target_url: str | None = Field(default=None, max_length=2000)
    mode: Literal["passive", "checks_only"] = "passive"
    frequency: Frequency = "weekly"
    authorization_confirmed: bool = False
    authorization_notes: str | None = Field(default=None, max_length=500)


class MonitorOut(BaseModel):
    id: str
    label: str
    target_id: str
    target_url: str | None
    mode: str
    frequency: str
    status: str
    authorization_confirmed: bool
    authorization_notes: str | None
    last_scan_id: str | None
    last_run_at: datetime | None
    next_run_at: datetime | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class MonitorList(BaseModel):
    items: list[MonitorOut]
    total: int


class MonitorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=1, max_length=200)
    frequency: Frequency | None = None


class FindingComparison(BaseModel):
    key: str
    rule_id: str
    title: str
    severity: str
    endpoint: str
    parameter: str | None = None
    source: str
    previous_severity: str | None = None
    current_severity: str | None = None


class ScanComparisonOut(BaseModel):
    scan_id: str
    previous_scan_id: str | None
    target: str
    current_findings: int
    previous_findings: int | None
    new_count: int
    resolved_count: int
    persistent_count: int
    new: list[FindingComparison]
    resolved: list[FindingComparison]
    persistent: list[FindingComparison]
    severity_changes: list[FindingComparison]
    posture_delta: float | None
    generated_at: datetime
