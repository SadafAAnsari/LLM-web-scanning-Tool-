"""Tests for report context assembly and HTML rendering.

The report is the product a client reads, so the tests pin the guarantees the
documentation makes: findings are ordered by severity, hostile evidence is
escaped rather than executed, and the wording never claims the target is safe.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.reports.context import build_report_context, owasp_category
from app.reports.html_report import render_html_report, report_paths, write_html_report


def _scan(**overrides) -> SimpleNamespace:
    created = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    values = dict(
        id="a" * 32,
        target_id="juice-shop",
        target_label="OWASP Juice Shop",
        target_url_display="http://localhost:3000",
        target_url_internal="http://127.0.0.1:3000",
        mode="passive",
        status="completed",
        created_at=created,
        started_at=created,
        finished_at=created + timedelta(seconds=42),
        scanner_config={},
        summary={},
        ai_status="pending",
        ai_model=None,
        error_message=None,
        warning_message=None,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def _finding(**overrides) -> SimpleNamespace:
    values = dict(
        id="f" * 32,
        rule_id="PY-HDR-001",
        title="Missing Content-Security-Policy",
        category="security headers",
        source="python",
        endpoint="http://localhost:3000/",
        method="GET",
        parameter=None,
        severity="Low",
        confidence="High",
        cwe_id="CWE-693",
        wasc_id=None,
        reference_url="https://owasp.org/",
        evidence="Content-Security-Policy header absent",
        description="The response does not set a CSP header.",
        remediation="Add a Content-Security-Policy header.",
        human_status="unreviewed",
        human_notes=None,
        analysis=None,
        remediation_advice=None,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


# --- owasp_category --------------------------------------------------------


def test_owasp_maps_headers_to_misconfiguration() -> None:
    assert owasp_category(_finding()).startswith("A05")


def test_owasp_maps_transport_issues_to_cryptographic_failures() -> None:
    finding = _finding(rule_id="PY-TLS-001", title="TLS certificate expiring", category="transport security")
    assert owasp_category(finding).startswith("A02")


def test_owasp_falls_back_to_unmapped() -> None:
    finding = _finding(rule_id="X", title="Something unusual", category="other", description="")
    assert owasp_category(finding).startswith("Unmapped")


# --- build_report_context --------------------------------------------------


def test_context_orders_findings_by_severity(settings) -> None:
    findings = [
        _finding(id="1" * 32, severity="Low", title="Low thing"),
        _finding(id="2" * 32, severity="Critical", title="Critical thing"),
        _finding(id="3" * 32, severity="Medium", title="Medium thing"),
    ]
    context = build_report_context(_scan(), findings, settings)
    assert [item["severity"] for item in context["findings"]] == ["Critical", "Medium", "Low"]


def test_context_counts_each_severity(settings) -> None:
    findings = [
        _finding(id="1" * 32, severity="High"),
        _finding(id="2" * 32, severity="High"),
        _finding(id="3" * 32, severity="Low"),
    ]
    context = build_report_context(_scan(), findings, settings)
    assert context["severity_counts"]["High"] == 2
    assert context["severity_counts"]["Low"] == 1
    assert context["total_findings"] == 3


def test_context_reports_the_duration(settings) -> None:
    context = build_report_context(_scan(), [], settings)
    assert context["scan"]["duration"] == "42s"


def test_context_says_an_empty_scan_is_not_proof_of_safety(settings) -> None:
    context = build_report_context(_scan(), [], settings)
    summary = context["executive_summary"].lower()
    assert "not proof" in summary
    assert "secure" in summary


def test_context_counts_human_review_statuses(settings) -> None:
    findings = [
        _finding(id="1" * 32, human_status="confirmed"),
        _finding(id="2" * 32, human_status="false_positive"),
        _finding(id="3" * 32, human_status="unreviewed"),
    ]
    context = build_report_context(_scan(), findings, settings)
    assert context["confirmed_count"] == 1
    assert context["false_positive_count"] == 1


def test_context_exposes_the_owasp_breakdown(settings) -> None:
    context = build_report_context(_scan(), [_finding()], settings)
    assert sum(context["owasp_counts"].values()) == 1


def test_context_scores_an_empty_scan_at_one_hundred(settings) -> None:
    assert build_report_context(_scan(), [], settings)["posture_score"] == 100.0


def test_context_describes_a_custom_target_scope(settings) -> None:
    scan = _scan(target_id="custom", target_url_display="https://example.test")
    context = build_report_context(scan, [], settings)
    assert "example.test" in context["scope_statement"]
    assert "explicitly confirmed authorisation" in context["scope_statement"]


def test_context_mentions_when_private_targets_were_allowed(settings) -> None:
    scan = _scan(
        target_id="custom",
        target_url_display="http://127.0.0.1:8080",
        scanner_config={"allow_private_targets": True},
    )
    context = build_report_context(scan, [], settings)
    assert "ALLOW_PRIVATE_TARGETS" in context["scope_statement"]


def test_context_uses_the_configured_author(settings) -> None:
    settings = settings.model_copy(update={"report_author": "Sadaf Akhtar Ansari"})
    context = build_report_context(_scan(), [], settings)
    assert context["author"] == "Sadaf Akhtar Ansari"


# --- render_html_report ----------------------------------------------------


def test_render_escapes_hostile_evidence(settings) -> None:
    finding = _finding(evidence="<script>alert('xss')</script>", title="<b>bold</b>")
    html = render_html_report(build_report_context(_scan(), [finding], settings))
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<b>bold</b>" not in html


def test_render_includes_the_scan_target(settings) -> None:
    html = render_html_report(build_report_context(_scan(), [_finding()], settings))
    assert "OWASP Juice Shop" in html
    assert "Missing Content-Security-Policy" in html


def test_render_states_the_passive_methodology(settings) -> None:
    html = render_html_report(build_report_context(_scan(), [], settings))
    assert "passive" in html.lower()


# --- report_paths / write_html_report -------------------------------------


def test_report_paths_use_the_short_scan_id(settings) -> None:
    html_path, pdf_path = report_paths(settings, "a" * 32)
    assert html_path.name == f"scan-{'a' * 12}-report.html"
    assert pdf_path.name == f"scan-{'a' * 12}-report.pdf"
    assert html_path.parent == settings.resolved_reports_dir


def test_write_html_report_returns_and_archives_the_document(settings) -> None:
    context = build_report_context(_scan(), [], settings)
    html, path = write_html_report(context, settings, "b" * 32)
    assert path.exists()
    assert path.read_text(encoding="utf-8") == html
