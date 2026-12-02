"""Report generation (HTML + PDF).

Reports are generated deterministically from stored data. They never invent
findings, never mark a test as "passed" because no alert was returned, and
always state the passive-only methodology and its limitations.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from ..config import Settings
from ..constants import normalize_cwe_id
from ..models import Finding, Scan
from ..services.posture import posture_score

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

OWASP_CATEGORIES = [
    ("A01:2021 Broken Access Control", ("access control", "idor", "csrf", "directory", "authorization", "privilege")),
    ("A02:2021 Cryptographic Failures", ("tls", "crypto", "encryption", "plaintext", "transport", "certificate", "hsts")),
    ("A03:2021 Injection", ("injection", "sql", "xss", "cross-site scripting", "command", "template")),
    ("A04:2021 Insecure Design", ("design", "business logic", "rate limit", "race condition")),
    ("A05:2021 Security Misconfiguration", ("configuration", "header", "cookie", "cors", "directory listing", "error", "default")),
    ("A06:2021 Vulnerable and Outdated Components", ("component", "outdated", "version", "library", "cve")),
    ("A07:2021 Identification and Authentication Failures", ("authentication", "session", "login", "password", "credential")),
    ("A08:2021 Software and Data Integrity Failures", ("integrity", "deserialization", "supply chain")),
    ("A09:2021 Security Logging and Monitoring Failures", ("logging", "monitoring", "audit")),
    ("A10:2021 Server-Side Request Forgery", ("ssrf", "server-side request")),
]


def owasp_category(finding: Finding) -> str:
    """Map a stored finding to an OWASP Top 10 2021 category.

    The mapping is heuristic and is presented as guidance, not as an
    authoritative classification.
    """
    haystack = " ".join(
        str(part or "")
        for part in (finding.category, finding.title, finding.rule_id, finding.description)
    ).lower()
    for label, keywords in OWASP_CATEGORIES:
        if any(keyword in haystack for keyword in keywords):
            return label
    return "Unmapped (manual triage required)"

METHODOLOGY_TEXT = (
    "The assessment used a non-destructive passive methodology. OWASP ZAP performed a bounded "
    "spider crawl of the authorised target and ZAP's passive scanning rules reviewed the resulting "
    "traffic. Additional deterministic Python checks inspected HTTP security headers, cookie "
    "attributes, transport scheme, information-disclosure headers, cache directives and error "
    "responses. No active attack payloads, authentication bypass attempts, brute force, exploitation "
    "or destructive requests were sent."
)

LIMITATIONS = [
    "Only the selected target origin was in scope. Results do not describe any other host.",
    "Scanning was passive. Absence of an alert is not evidence that the application is secure; it means "
    "the configured checks did not observe the condition in the crawled traffic.",
    "ZAP reports what its crawled coverage reached. Pages behind authentication or unlinked routes were "
    "not discovered unless reached by the spider.",
    "Python checks are configuration heuristics. A missing header or an error response is an observation, "
    "not proof of an exploitable vulnerability.",
    "AI analysis, when present, is an interpretation of recorded evidence produced by a local language "
    "model. It is not a finding, not a human verification and not a calibrated risk score.",
    "Human review status is recorded per finding. Only findings explicitly marked 'confirmed' by a human "
    "reviewer should be treated as validated.",
    "The scanner does not test for business-logic flaws, access-control weaknesses requiring multiple "
    "accounts, or vulnerabilities that need active exploitation to confirm.",
]


def _duration(scan: Scan) -> str:
    if not scan.started_at or not scan.finished_at:
        return "n/a"
    seconds = (scan.finished_at - scan.started_at).total_seconds()
    if seconds < 60:
        return f"{seconds:.0f}s"
    return f"{seconds // 60:.0f}m {seconds % 60:.0f}s"


def _finding_context(finding: Finding) -> dict:
    analysis = finding.analysis
    advice = getattr(finding, "remediation_advice", None)
    return {
        "id": finding.id,
        "short_id": finding.id[:8],
        "title": finding.title,
        "rule_id": finding.rule_id,
        "source": finding.source,
        "category": finding.category,
        "endpoint": finding.endpoint,
        "method": finding.method or "GET",
        "parameter": finding.parameter,
        "severity": finding.severity,
        "confidence": finding.confidence or "not stated",
        "cwe_id": normalize_cwe_id(finding.cwe_id),
        "wasc_id": finding.wasc_id,
        "reference_url": finding.reference_url,
        "owasp": owasp_category(finding),
        "evidence": finding.evidence,
        "description": finding.description,
        "remediation": finding.remediation,
        "human_status": finding.human_status,
        "human_notes": finding.human_notes,
        "remediation_advice": (
            {
                "status": advice.status,
                "model": advice.model,
                "language": advice.language,
                "explanation": advice.explanation,
                "root_cause": advice.root_cause,
                "risk": advice.risk,
                "remediation_steps": advice.remediation_steps or [],
                "secure_coding": advice.secure_coding or [],
                "before_code": advice.before_code,
                "after_code": advice.after_code,
                "testing_steps": advice.testing_steps or [],
                "verification_steps": advice.verification_steps or [],
                "limitations": advice.limitations or [],
                "references": advice.references or [],
                "error_message": advice.error_message,
            }
            if advice
            else None
        ),
        "ai": {
            "status": analysis.status,
            "model": analysis.model,
            "summary": analysis.summary,
            "observed_facts": analysis.observed_facts or [],
            "assessment": analysis.assessment,
            "evidence_support": analysis.evidence_support,
            "severity_recommendation": analysis.severity_recommendation,
            "remediation_steps": analysis.remediation_steps or [],
            "verification_steps": analysis.verification_steps or [],
            "limitations": analysis.limitations or [],
            "references": analysis.references or [],
            "error_message": analysis.error_message,
        }
        if analysis
        else None,
    }


def build_report_context(scan: Scan, findings: list[Finding], settings: Settings) -> dict:
    severity_counter = Counter(finding.severity for finding in findings)
    category_counter = Counter(finding.category for finding in findings)
    ordered_findings = sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.index(item.severity) if item.severity in SEVERITY_ORDER else 5, item.title),
    )

    confirmed = sum(1 for finding in findings if finding.human_status == "confirmed")
    false_positive = sum(1 for finding in findings if finding.human_status == "false_positive")
    authorization = (scan.scanner_config or {}).get("authorization") or {}
    is_custom = scan.target_id == "custom"

    limitations = list(LIMITATIONS)
    if is_custom:
        limitations[0] = (
            f"Only the user-supplied target {scan.target_url_display} was in scope: one host, port and "
            "path prefix. That target was accepted after the operator attested that they hold full "
            "authorisation; results do not describe any other host or path."
        )
        private_allowed = bool((scan.scanner_config or {}).get("allow_private_targets"))
        scope_statement = (
            f"The operator explicitly confirmed authorisation to test {scan.target_url_display} before "
            "the scan was queued. The server normalised the input to one host, port and path prefix and "
            "rejected query strings, fragments, credentials, out-of-scope paths and cloud-metadata "
            "addresses. "
            + (
                "Private, loopback and link-local targets were permitted because ALLOW_PRIVATE_TARGETS "
                "was enabled on this server. "
                if private_allowed
                else "Private, loopback and link-local addresses were rejected. "
            )
            + "The scan remained passive and non-destructive."
        )
    else:
        scope_statement = (
            f"The scan was restricted to the bundled lab target {scan.target_url_display}. The host, "
            "port and path came from the server-side allow-list, not from the request."
        )

    if not findings:
        executive_summary = (
            "The passive scan completed and no alerts or configuration observations were stored. "
            "This is NOT proof that the application is secure. It means the configured passive checks "
            "did not observe the conditions they look for in the traffic that was crawled. "
            "Manual testing and active verification are still required."
        )
    else:
        parts = [
            f"The passive assessment of {scan.target_label} stored {len(findings)} unique finding(s) "
            f"after de-duplication: "
            + ", ".join(
                f"{count} {severity.lower()}" for severity in SEVERITY_ORDER if (count := severity_counter.get(severity))
            )
            + "."
        ]
        if severity_counter.get("Critical") or severity_counter.get("High"):
            parts.append(
                "Findings at the higher end of the scale require prompt human review; scanner severity is "
                "an initial triage label, not a confirmed risk rating."
            )
        parts.append(
            f"Human review has confirmed {confirmed} finding(s) and marked {false_positive} as false positives."
        )
        if scan.ai_status in {"completed", "partial"}:
            parts.append(
                "AI explanations were generated for a subset of findings and are stored separately from the "
                "scanner evidence; they do not change the recorded scanner severity."
            )
        executive_summary = " ".join(parts)

    attack_surface = (scan.summary or {}).get("attack_surface") or {}
    technologies = (scan.summary or {}).get("technologies") or []
    owasp_counter = Counter(owasp_category(finding) for finding in ordered_findings)
    remediation_count = sum(1 for finding in ordered_findings if getattr(finding, "remediation_advice", None))

    return {
        "report_title": "Web Application Security Assessment Report",
        "project_title": settings.app_name,
        "author": settings.report_author,
        "organisation": settings.report_organisation,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan": {
            "id": scan.id,
            "short_id": scan.id[:8],
            "status": scan.status,
            "mode": scan.mode,
            "target_id": scan.target_id,
            "target_label": scan.target_label,
            "target_url": scan.target_url_display,
            "target_kind": "custom" if is_custom else "bundled",
            "authorization": authorization,
            "created_at": scan.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "started_at": scan.started_at.strftime("%Y-%m-%d %H:%M:%S") if scan.started_at else "not started",
            "finished_at": scan.finished_at.strftime("%Y-%m-%d %H:%M:%S") if scan.finished_at else "not finished",
            "duration": _duration(scan),
            "ai_status": scan.ai_status,
            "ai_model": scan.ai_model,
            "error_message": scan.error_message,
            "warning_message": scan.warning_message,
            "scanner_config": scan.scanner_config or {},
            "summary": scan.summary or {},
        },
        "findings": [_finding_context(finding) for finding in ordered_findings],
        "severity_counts": {severity: severity_counter.get(severity, 0) for severity in SEVERITY_ORDER},
        "total_findings": len(findings),
        "category_counts": dict(sorted(category_counter.items(), key=lambda item: (-item[1], item[0]))),
        "source_counts": dict(Counter(finding.source for finding in findings)),
        "owasp_counts": dict(sorted(owasp_counter.items(), key=lambda item: (-item[1], item[0]))),
        "posture_score": posture_score({key.value if hasattr(key, "value") else key: value for key, value in severity_counter.items()}),
        "attack_surface": attack_surface,
        "technologies": technologies,
        "remediation_count": remediation_count,
        "confirmed_count": confirmed,
        "false_positive_count": false_positive,
        "executive_summary": executive_summary,
        "methodology": METHODOLOGY_TEXT,
        "scope_statement": scope_statement,
        "limitations": limitations,
        "ai_available": bool(scan.ai_status in {"completed", "partial"}),
        "ai_note": (
            "AI-generated text is clearly labelled 'AI assessed'. It is advisory, may be wrong, and must be "
            "verified by a human before being reported as a vulnerability."
        ),
    }
