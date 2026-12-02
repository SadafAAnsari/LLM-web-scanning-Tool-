from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..constants import AiStatus, HumanStatus, ScanMode, ScanStatus
from .base import Base, utcnow


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_label: Mapped[str] = mapped_column(String(200), nullable=False)
    target_url_display: Mapped[str] = mapped_column(String(500), nullable=False)
    target_url_internal: Mapped[str] = mapped_column(String(500), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default=ScanMode.PASSIVE)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=ScanStatus.QUEUED, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stage: Mapped[str] = mapped_column(String(200), default="Queued", nullable=False)

    scanner_config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ai_status: Mapped[str] = mapped_column(String(20), default=AiStatus.PENDING, nullable=False)
    ai_model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    warning_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="Finding.severity_rank"
    )
    resources: Mapped[list["DiscoveredResource"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "dedup_hash", name="uq_findings_scan_dedup"),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(32), ForeignKey("scans.id", ondelete="CASCADE"), index=True)

    # --- Original scanner output (never modified by the AI) -------------
    source: Mapped[str] = mapped_column(String(20), nullable=False)  # zap | python
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    endpoint: Mapped[str] = mapped_column(String(800), nullable=False, index=True)
    method: Mapped[str | None] = mapped_column(String(12), nullable=True)
    parameter: Mapped[str | None] = mapped_column(String(200), nullable=True)
    attack: Mapped[str | None] = mapped_column(String(500), nullable=True)

    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    severity_rank: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    confidence: Mapped[str | None] = mapped_column(String(40), nullable=True)

    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reference_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    wasc_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    zap_plugin_id: Mapped[str | None] = mapped_column(String(20), nullable=True)

    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    # --- Human verification (separate from AI and scanner) --------------
    human_status: Mapped[str] = mapped_column(String(20), default=HumanStatus.UNREVIEWED, nullable=False, index=True)
    human_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    analysis: Mapped["AiAnalysis | None"] = relationship(
        back_populates="finding", cascade="all, delete-orphan", uselist=False
    )
    remediation_advice: Mapped["RemediationAdvice | None"] = relationship(
        back_populates="finding", cascade="all, delete-orphan", uselist=False
    )


class DiscoveredResource(Base):
    """One endpoint, form, script or API artefact found during recon."""

    __tablename__ = "discovered_resources"
    __table_args__ = (
        UniqueConstraint("scan_id", "method", "url", name="uq_resource_scan_url"),
        Index("ix_resources_scan_kind", "scan_id", "kind"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    source: Mapped[str] = mapped_column(String(30), default="html", nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    auth_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sensitive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    parameters: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="resources")


class MonitoredTarget(Base):
    """An explicitly authorised target with a recurring passive scan schedule."""

    __tablename__ = "monitored_targets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    mode: Mapped[str] = mapped_column(String(32), default="passive", nullable=False)
    frequency: Mapped[str] = mapped_column(String(20), default="weekly", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False, index=True)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_scan_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class AuditLog(Base):
    """Append-only record of scope-sensitive operations. No secrets are stored."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)
    event: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(120), default="operator", nullable=False)
    target: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class RemediationAdvice(Base):
    """Latest AI remediation proposal for one finding.

    Source snippets submitted by the user are never persisted; only the
    generated advice and the language label are stored.
    """

    __tablename__ = "remediation_advice"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    finding_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("findings.id", ondelete="CASCADE"), unique=True, index=True
    )
    status: Mapped[str] = mapped_column(String(20), default=AiStatus.PENDING, nullable=False)
    provider: Mapped[str] = mapped_column(String(40), default="ollama", nullable=False)
    model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    language: Mapped[str] = mapped_column(String(40), default="auto", nullable=False)

    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    secure_coding: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    before_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    after_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    testing_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    verification_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    references: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt_version: Mapped[str] = mapped_column(String(20), default="1.0", nullable=False)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    finding: Mapped[Finding] = relationship(back_populates="remediation_advice")


class AiAnalysis(Base):
    __tablename__ = "ai_analyses"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    finding_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("findings.id", ondelete="CASCADE"), unique=True, index=True
    )
    status: Mapped[str] = mapped_column(String(20), default=AiStatus.PENDING, nullable=False)
    provider: Mapped[str] = mapped_column(String(40), default="ollama", nullable=False)
    model: Mapped[str | None] = mapped_column(String(120), nullable=True)

    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_facts: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    assessment: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_support: Mapped[str | None] = mapped_column(String(30), nullable=True)
    severity_recommendation: Mapped[str | None] = mapped_column(String(20), nullable=True)
    remediation_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    verification_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    references: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list, nullable=False)
    retrieved_context: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)

    raw_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt_version: Mapped[str] = mapped_column(String(20), default="1.0", nullable=False)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    finding: Mapped[Finding] = relationship(back_populates="analysis")
