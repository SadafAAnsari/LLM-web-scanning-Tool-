"""Normalisation and de-duplication of scanner findings.

ZAP alerts and Python check results are converted into a single internal shape
before they are persisted. The original scanner severity, rule id and evidence
are preserved verbatim (apart from secret redaction and length caps) so that AI
output can never overwrite scanner facts.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..constants import SEVERITY_ORDER, Severity, normalize_severity
from ..services.redaction import redact_text, redact_url
from .custom_checks import CheckFinding

MAX_EVIDENCE = 5000
MAX_TITLE = 300
MAX_ENDPOINT = 800


@dataclass
class UnifiedFinding:
    source: str
    rule_id: str
    title: str
    category: str
    endpoint: str
    severity: str
    evidence: str
    description: str
    remediation: str
    reference_url: str | None = None
    cwe_id: str | None = None
    wasc_id: str | None = None
    zap_plugin_id: str | None = None
    method: str | None = None
    parameter: str | None = None
    attack: str | None = None
    confidence: str | None = None
    dedup_hash: str = field(default="")

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 4)

    def finalise(self) -> "UnifiedFinding":
        self.title = (self.title or "Untitled finding").strip()[:MAX_TITLE]
        self.endpoint = (self.endpoint or "/").strip()[:MAX_ENDPOINT]
        self.evidence = redact_text(self.evidence or "", max_chars=MAX_EVIDENCE)
        self.description = redact_text(self.description or "", max_chars=4000)
        self.remediation = redact_text(self.remediation or "", max_chars=4000)
        self.severity = normalize_severity(self.severity)
        self.dedup_hash = compute_dedup_hash(
            self.source, self.rule_id, self.endpoint, self.parameter, self.evidence
        )
        return self


def compute_dedup_hash(
    source: str, rule_id: str, endpoint: str, parameter: str | None, evidence: str
) -> str:
    """Stable hash for duplicate detection within a single scan."""
    fingerprint = "|".join(
        [
            source.strip().lower(),
            rule_id.strip().lower(),
            endpoint.strip().lower(),
            (parameter or "").strip().lower(),
            re.sub(r"\s+", " ", (evidence or "").strip().lower())[:300],
        ]
    )
    return hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()


def endpoint_from_url(url: str) -> str:
    """Reduce a scanned URL to a path+query endpoint suitable for display."""
    if not url:
        return "/"
    try:
        parsed = urlparse(url)
    except ValueError:
        return url[:MAX_ENDPOINT]
    if parsed.scheme and parsed.netloc:
        path = parsed.path or "/"
        endpoint = f"{path}?{parsed.query}" if parsed.query else path
    else:
        endpoint = url
    return redact_url(endpoint)[:MAX_ENDPOINT]


ZAP_CATEGORY_RULES: list[tuple[str, str]] = [
    ("sql injection", "Injection"),
    ("cross site scripting", "Cross-site scripting"),
    ("cross-site scripting", "Cross-site scripting"),
    ("xss", "Cross-site scripting"),
    ("csrf", "Cross-site request forgery"),
    ("path traversal", "Path traversal"),
    ("directory browsing", "Information disclosure"),
    ("information disclosure", "Information disclosure"),
    ("content security policy", "Security headers"),
    ("anti-clickjacking", "Security headers"),
    ("x-frame-options", "Security headers"),
    ("strict-transport-security", "Transport security"),
    ("cookie", "Cookie configuration"),
    ("session", "Session management"),
    ("server leaks", "Information disclosure"),
    ("error", "Error handling"),
    ("authentication", "Authentication"),
    ("access control", "Access control"),
    ("redirect", "Redirect handling"),
    ("injection", "Injection"),
]


def _zap_category(name: str) -> str:
    lowered = (name or "").lower()
    for needle, category in ZAP_CATEGORY_RULES:
        if needle in lowered:
            return category
    return "Other"


def normalize_zap_alert(alert: dict) -> list[UnifiedFinding]:
    """Convert one ZAP alert (with its instances) into unified findings."""
    findings: list[UnifiedFinding] = []
    instances = alert.get("instances") or []
    if not instances:
        instances = [
            {
                "uri": alert.get("url", ""),
                "method": alert.get("method"),
                "param": alert.get("param"),
                "attack": alert.get("attack"),
                "evidence": alert.get("evidence"),
            }
        ]

    name = str(alert.get("name") or alert.get("alert") or "ZAP alert")
    plugin_id = str(alert.get("pluginId") or alert.get("pluginid") or "")
    risk = alert.get("risk") or alert.get("riskdesc") or "Informational"
    confidence = alert.get("confidence")
    cwe_id = alert.get("cweid") or alert.get("cweId")
    wasc_id = alert.get("wascid") or alert.get("wascId")

    for instance in instances:
        uri = str(instance.get("uri") or instance.get("url") or alert.get("url") or "")
        evidence = instance.get("evidence") or alert.get("evidence") or ""
        other_info = instance.get("otherinfo") or ""
        parameter = instance.get("param") or instance.get("parameter")
        attack = instance.get("attack")

        evidence_parts = [f"ZAP alert '{name}' (plugin {plugin_id}) at {uri}"]
        if instance.get("method"):
            evidence_parts.append(f"Method: {instance['method']}")
        if parameter:
            evidence_parts.append(f"Parameter: {parameter}")
        if attack:
            evidence_parts.append(f"Attack: {attack}")
        if evidence:
            evidence_parts.append(f"Evidence: {evidence}")
        if other_info:
            evidence_parts.append(f"Additional info: {other_info}")

        finding = UnifiedFinding(
            source="zap",
            rule_id=f"ZAP-{plugin_id}" if plugin_id else "ZAP-ALERT",
            title=name,
            category=_zap_category(name),
            endpoint=endpoint_from_url(uri),
            severity=_zap_risk_to_severity(str(risk)),
            evidence="\n".join(evidence_parts),
            description=str(alert.get("description") or ""),
            remediation=str(alert.get("solution") or ""),
            reference_url=(str(alert.get("reference") or "").split("\n")[0].strip() or None),
            cwe_id=str(cwe_id) if cwe_id else None,
            wasc_id=str(wasc_id) if wasc_id else None,
            zap_plugin_id=plugin_id or None,
            method=str(instance.get("method") or "GET"),
            parameter=str(parameter) if parameter else None,
            attack=str(attack) if attack else None,
            confidence=str(confidence) if confidence else None,
        )
        findings.append(finding.finalise())
    return findings


def _zap_risk_to_severity(risk: str) -> str:
    # ZAP encodes risk as "High (Medium)" inside riskdesc - use the first token.
    first_token = risk.replace("(", " ").split(" ")[0]
    return normalize_severity(first_token)


def normalize_python_check(finding: CheckFinding) -> UnifiedFinding:
    return UnifiedFinding(
        source="python",
        rule_id=finding.rule_id,
        title=finding.title,
        category=finding.category,
        endpoint=finding.endpoint,
        severity=finding.severity,
        evidence=finding.evidence,
        description=finding.description,
        remediation=finding.remediation,
        reference_url=finding.reference_url,
        cwe_id=finding.cwe_id,
        method=finding.method,
        parameter=finding.parameter,
        confidence=finding.confidence,
    ).finalise()


def deduplicate(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    """Remove duplicate findings while keeping the highest-severity occurrence."""
    by_hash: dict[str, UnifiedFinding] = {}
    for finding in findings:
        existing = by_hash.get(finding.dedup_hash)
        if existing is None or finding.severity_rank < existing.severity_rank:
            by_hash[finding.dedup_hash] = finding
    return sorted(by_hash.values(), key=lambda item: (item.severity_rank, item.title, item.endpoint))


def summarise(findings: list[UnifiedFinding]) -> dict:
    counts = {severity.value: 0 for severity in Severity}
    categories: dict[str, int] = {}
    sources: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        categories[finding.category] = categories.get(finding.category, 0) + 1
        sources[finding.source] = sources.get(finding.source, 0) + 1

    return {
        "total": len(findings),
        "by_severity": counts,
        "by_category": dict(sorted(categories.items(), key=lambda item: (-item[1], item[0]))),
        "by_source": sources,
    }
