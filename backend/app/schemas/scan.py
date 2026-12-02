from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..constants import ScanMode, ScanStatus

ScanDepth = Literal["standard", "deep"]


class ScanCreate(BaseModel):
    """Request body for POST /api/scans.

    ``target_id`` selects a bundled lab target, or the literal ``custom`` for a
    user-supplied website. A custom request must include ``target_url`` and set
    ``authorization_confirmed`` to true; the service re-validates and resolves
    the host before anything is scanned.
    """

    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(min_length=1, max_length=64, description="Approved target id or 'custom'")
    target_url: str | None = Field(
        default=None,
        max_length=2000,
        description="Public website origin, required when target_id is 'custom'",
    )
    authorization_confirmed: bool = Field(
        default=False,
        description="Operator attests that they hold authorisation to test the target",
    )
    authorization_notes: str | None = Field(default=None, max_length=500)
    mode: ScanMode = Field(default=ScanMode.PASSIVE, description="Non-destructive scan profile")
    depth: ScanDepth = Field(
        default="standard",
        description=(
            "standard = fast bounded crawl; deep = deeper crawl, JavaScript bundle analysis, "
            "curated endpoint discovery and a CORS probe, still inside the same time budget"
        ),
    )


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    total: int = 0


class ScanOut(BaseModel):
    id: str
    target_id: str
    target_label: str
    target_url: str
    target_kind: str = "bundled"
    authorization_confirmed: bool = False
    mode: str
    depth: ScanDepth = "standard"
    status: ScanStatus
    progress: int
    stage: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    ai_status: str
    ai_model: str | None = None
    error_message: str | None = None
    warning_message: str | None = None
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)
    findings_total: int = 0


class ScanList(BaseModel):
    items: list[ScanOut]
    total: int
