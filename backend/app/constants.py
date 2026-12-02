"""Domain enumerations shared by models, schemas and the scanner."""

from __future__ import annotations

from enum import StrEnum


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanMode(StrEnum):
    """Only non-destructive modes are implemented."""

    PASSIVE = "passive"          # ZAP spider + ZAP passive scan + Python checks
    CHECKS_ONLY = "checks_only"  # Python HTTP configuration checks only


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_ORDER: dict[str, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}


class AiStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"
    SKIPPED = "skipped"


class EvidenceSupport(StrEnum):
    SUPPORTED = "supported"
    PARTIALLY_SUPPORTED = "partially_supported"
    INSUFFICIENT = "insufficient"


class HumanStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


def normalize_severity(value: str | None) -> str:
    """Map known scanner severities onto the canonical five-level scale."""
    if not value:
        return Severity.INFORMATIONAL
    cleaned = value.strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFORMATIONAL,
        "info": Severity.INFORMATIONAL,
        "warning": Severity.MEDIUM,
    }
    return mapping.get(cleaned, Severity.INFORMATIONAL)


def normalize_cwe_id(value: str | None) -> str | None:
    """Return a CWE identifier as its bare number.

    ZAP alerts and the Python rules use different spellings ("693" versus
    "CWE-693"). Presentation code adds the ``CWE-`` prefix itself, so storing
    one canonical numeric form keeps the UI from rendering "CWE-CWE-693".
    """
    if not value:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    digits = "".join(character for character in cleaned if character.isdigit())
    return digits or cleaned
