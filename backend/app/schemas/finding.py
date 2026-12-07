from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..constants import AiStatus, EvidenceSupport, HumanStatus, Severity

MAX_LIST_ITEMS = 12
MAX_ITEM_CHARS = 1200


class ReferenceItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    title: str = Field(min_length=3, max_length=200)
    url: str = Field(min_length=8, max_length=400)

    @field_validator("url")
    @classmethod
    def _http_only(cls, value: str) -> str:
        if not value.startswith(("https://", "http://")):
            raise ValueError("reference URL must start with http:// or https://")
        return value


class AiAnalysisOutput(BaseModel):
    """Validated structured output produced by the language model.

    ``severity_recommendation`` is intentionally a *separate* field from the
    scanner severity; the application never overwrites scanner data with it.
    """

    model_config = ConfigDict(extra="ignore")

    summary: str = Field(min_length=10, max_length=2500)
    observed_facts: list[str] = Field(default_factory=list)
    assessment: str = Field(min_length=10, max_length=3000)
    evidence_support: EvidenceSupport
    severity_recommendation: Severity
    remediation_steps: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    references: list[ReferenceItem] = Field(default_factory=list)

    @field_validator("observed_facts", "remediation_steps", "verification_steps", "limitations")
    @classmethod
    def _clean_list(cls, value: list[str]) -> list[str]:
        cleaned = [str(item).strip()[:MAX_ITEM_CHARS] for item in value if str(item).strip()]
        return cleaned[:MAX_LIST_ITEMS]

    @field_validator("references")
    @classmethod
    def _cap_references(cls, value: list[ReferenceItem]) -> list[ReferenceItem]:
        return value[:6]

    @model_validator(mode="after")
    def _require_actionable_output(self) -> "AiAnalysisOutput":
        if not self.remediation_steps:
            raise ValueError("remediation_steps must contain at least one step")
        if not self.limitations:
            raise ValueError("limitations must contain at least one explicit limitation")
        return self


class AnalysisOut(BaseModel):
    id: str
    finding_id: str
    status: AiStatus
    provider: str
    model: str | None = None
    summary: str | None = None
    observed_facts: list[str] = Field(default_factory=list)
    assessment: str | None = None
    evidence_support: str | None = None
    severity_recommendation: str | None = None
    remediation_steps: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    references: list[dict[str, str]] = Field(default_factory=list)
    retrieved_context: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str | None = None
    duration_ms: float | None = None
    created_at: datetime | None = None
    completed_at: datetime | None = None
    prompt_version: str = "1.0"


class FindingOut(BaseModel):
    id: str
    scan_id: str
    source: str
    rule_id: str
    title: str
    category: str
    endpoint: str
    method: str | None = None
    severity: str
    confidence: str | None = None
    human_status: str
    ai_status: str = AiStatus.PENDING
    cwe_id: str | None = None
    reference_url: str | None = None
    has_remediation: bool = False

    @field_validator("ai_status", mode="before")
    @classmethod
    def _default_ai_status(cls, value: str | None) -> str:
        return value or AiStatus.PENDING


class FindingDetail(FindingOut):
    parameter: str | None = None
    attack: str | None = None
    evidence: str
    description: str
    remediation: str
    wasc_id: str | None = None
    zap_plugin_id: str | None = None
    human_notes: str | None = None
    reviewed_at: datetime | None = None
    created_at: datetime
    analysis: AnalysisOut | None = None
    remediation_advice: dict[str, Any] | None = None
    scan: dict[str, Any] | None = None


class FindingList(BaseModel):
    items: list[FindingOut]
    total: int
    filtered_total: int


class ReviewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    human_status: HumanStatus
    human_notes: str | None = Field(default=None, max_length=2000)


class BulkAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    only_pending: bool = True
    limit: int = Field(default=10, ge=1, le=50)
