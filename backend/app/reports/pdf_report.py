"""PDF report generation with ReportLab.

The PDF mirrors the HTML report. All untrusted values are XML-escaped before
being placed into ReportLab paragraphs.
"""

from __future__ import annotations

import io
import logging
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ..config import Settings
from .html_report import report_paths

logger = logging.getLogger(__name__)

SEVERITY_COLOURS = {
    "Critical": colors.HexColor("#7f1d1d"),
    "High": colors.HexColor("#b91c1c"),
    "Medium": colors.HexColor("#b45309"),
    "Low": colors.HexColor("#0369a1"),
    "Informational": colors.HexColor("#475569"),
}


def _safe(value: object) -> str:
    """Escape for ReportLab and drop characters the base-14 fonts cannot show."""
    text = "" if value is None else str(value)
    text = text.encode("cp1252", errors="replace").decode("cp1252")
    return escape(text)


def _para(value: object, style: ParagraphStyle) -> Paragraph:
    text = _safe(value).replace("\n", "<br/>")
    return Paragraph(text, style)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("TitleX", parent=base["Title"], fontSize=22, leading=26, spaceAfter=4, alignment=TA_LEFT),
        "subtitle": ParagraphStyle("SubX", parent=base["Normal"], fontSize=9, textColor=colors.HexColor("#475569"), spaceAfter=14),
        "h1": ParagraphStyle("H1X", parent=base["Heading1"], fontSize=14, leading=18, spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("H2X", parent=base["Heading2"], fontSize=11.5, leading=15, spaceBefore=12, spaceAfter=4),
        "h3": ParagraphStyle("H3X", parent=base["Heading3"], fontSize=9, leading=12, spaceBefore=8, spaceAfter=2,
                             textColor=colors.HexColor("#334155")),
        "body": ParagraphStyle("BodyX", parent=base["BodyText"], fontSize=9, leading=12.5, spaceAfter=3),
        "small": ParagraphStyle("SmallX", parent=base["BodyText"], fontSize=8, leading=11,
                                textColor=colors.HexColor("#475569")),
        "code": ParagraphStyle("CodeX", parent=base["BodyText"], fontName="Courier", fontSize=7.4, leading=9.6,
                               backColor=colors.HexColor("#f1f5f9"), borderPadding=5, spaceBefore=3, spaceAfter=7,
                               wordWrap="CJK"),
        "bullet": ParagraphStyle("BulletX", parent=base["BodyText"], fontSize=9, leading=12.5, leftIndent=10),
    }


class _NumberedCanvas:
    """Adds 'Page x of y' footers."""


def _footer(canvas, doc) -> None:  # pragma: no cover - drawing side effect
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(18 * mm, 12 * mm, "Passive assessment of an authorised application - not a security certification.")
    canvas.drawRightString(192 * mm, 12 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf_report(context: dict, settings: Settings | None = None, scan_id: str = "") -> bytes:
    styles = _styles()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=context.get("report_title", "Security Assessment Report"),
        author=str(context.get("author", "")),
        subject=f"Passive security assessment of {context['scan']['target_label']}",
    )
    story: list = []
    scan = context["scan"]

    story.append(_para(context["report_title"], styles["title"]))
    story.append(_para(f"{context['organisation']} - {context['author']}", styles["subtitle"]))
    story.append(Spacer(1, 4))

    # --- identification table ---
    rows = [
        ["Scan ID", scan["id"]],
        ["Authorised target", f"{scan['target_label']} ({scan['target_url']})"],
        ["Scan mode", f"{scan['mode']} (passive, non-destructive)"],
        ["Created / started / finished", f"{scan['created_at']} / {scan['started_at']} / {scan['finished_at']}"],
        ["Duration", scan["duration"]],
        ["Status", str(scan["status"])],
        ["AI analysis", f"{scan['ai_status']}" + (f" (model {scan['ai_model']})" if scan.get("ai_model") else "")],
        ["Report generated", context["generated_at"]],
    ]
    table = Table([[ _para(a, styles["small"]), _para(b, styles["body"])] for a, b in rows], colWidths=[42 * mm, 126 * mm])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(Spacer(1, 8))
    story.append(table)

    if scan.get("error_message"):
        story.append(Spacer(1, 8))
        story.append(_para(f"<b>Scan error:</b> {scan['error_message']}", styles["small"]))
    if scan.get("warning_message"):
        story.append(Spacer(1, 4))
        story.append(_para(f"<b>Warnings:</b> {scan['warning_message']}", styles["small"]))

    # --- methodology ---
    story.append(Paragraph("1. Scope, authorisation and methodology", styles["h1"]))
    story.append(_para(context.get("scope_statement", ""), styles["body"]))
    authorization = scan.get("authorization") or {}
    if authorization.get("confirmed"):
        story.append(
            _para(
                "<b>Authorisation attestation:</b> confirmed by the operator"
                + (f" at {authorization.get('confirmed_at')}" if authorization.get("confirmed_at") else "")
                + f" before the scan was queued ({authorization.get('statement')}).",
                styles["small"],
            )
        )
    story.append(_para(context["methodology"], styles["body"]))
    story.append(Paragraph("Scope limitations", styles["h3"]))
    for item in context["limitations"]:
        story.append(_para(f"- {item}", styles["bullet"]))
    story.append(Spacer(1, 6))
    story.append(
        _para(
            "<b>Statement on absence of alerts:</b> a scan returning no alerts is not a passed security test. "
            "Passive checks only observe what they were configured to observe in collected traffic. This report "
            "must not be represented as proof that the application is free of vulnerabilities.",
            styles["small"],
        )
    )

    # --- executive summary ---
    story.append(Paragraph("2. Executive summary", styles["h1"]))
    story.append(_para(context["executive_summary"], styles["body"]))
    story.append(Spacer(1, 4))

    severity_rows = [[_para("Severity (scanner rating)", styles["small"]), _para("Count", styles["small"])]]
    for severity, count in context["severity_counts"].items():
        severity_rows.append([_para(severity, styles["body"]), _para(count, styles["body"])])
    severity_rows.append([_para("<b>Total unique findings</b>", styles["body"]), _para(f"<b>{context['total_findings']}</b>", styles["body"])])
    severity_table = Table(severity_rows, colWidths=[80 * mm, 30 * mm], hAlign="LEFT")
    severity_style = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
    ]
    for index, severity in enumerate(context["severity_counts"], start=1):
        severity_style.append(("TEXTCOLOR", (0, index), (0, index), SEVERITY_COLOURS.get(severity, colors.black)))
    severity_table.setStyle(TableStyle(severity_style))
    story.append(severity_table)

    if context["category_counts"]:
        story.append(Paragraph("Findings by category", styles["h3"]))
        for category, count in context["category_counts"].items():
            story.append(_para(f"- {category}: {count}", styles["bullet"]))

    story.append(
        _para(
            f"Human-verified: {context['confirmed_count']} - false positives: {context['false_positive_count']}. "
            "Scanner severity is an initial triage rating. AI recommendations and human review status are "
            "recorded separately and never overwrite the scanner rating.",
            styles["small"],
        )
    )
    story.append(
        _para(
            f"<b>Security posture score:</b> {context.get('posture_score', 100)} / 100. A communication aid "
            "derived from the severity mix, not a certification.",
            styles["small"],
        )
    )

    # --- attack surface ---
    attack_surface = context.get("attack_surface") or {}
    technologies = context.get("technologies") or []
    story.append(Paragraph("3. Attack surface and technology fingerprinting", styles["h1"]))
    if attack_surface:
        surface_rows = [
            ["Discovered resources", attack_surface.get("total_resources", 0)],
            ["Endpoints", attack_surface.get("total_endpoints", 0)],
            ["HTML forms", attack_surface.get("total_forms", 0)],
            ["Parameters", attack_surface.get("total_parameters", 0)],
            ["API / GraphQL endpoints", attack_surface.get("api_endpoints", 0)],
            ["Authentication-required resources", attack_surface.get("auth_required", 0)],
            ["Potentially sensitive resources", attack_surface.get("sensitive", 0)],
            ["Tested by deterministic checks", attack_surface.get("tested", 0)],
            ["Not individually tested", attack_surface.get("untested", 0)],
        ]
        surface_table = Table(
            [[_para(a, styles["small"]), _para(b, styles["body"])] for a, b in surface_rows],
            colWidths=[70 * mm, 40 * mm],
            hAlign="LEFT",
        )
        surface_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(surface_table)
        story.append(
            _para(
                "Discovery is passive and bounded. 'Not individually tested' does not mean 'safe'.",
                styles["small"],
            )
        )
    else:
        story.append(_para("No attack-surface data was recorded for this scan.", styles["body"]))
    if technologies:
        story.append(Paragraph("Detected technologies", styles["h3"]))
        for tech in technologies:
            confidence = tech.get("confidence")
            percentage = f"{round(float(confidence) * 100)}%" if isinstance(confidence, (int, float)) else "n/a"
            story.append(
                _para(
                    f"- {tech.get('name')} ({tech.get('category')}, confidence {percentage}): "
                    f"{tech.get('evidence') or ''}",
                    styles["bullet"],
                )
            )

    # --- findings ---
    story.append(Paragraph("4. Detailed findings", styles["h1"]))
    if not context["findings"]:
        story.append(
            _para(
                "No findings were stored for this scan. This does not mean the application passed: it means the "
                "passive checks produced no alert or observation for the traffic that was collected.",
                styles["body"],
            )
        )
    for index, finding in enumerate(context["findings"], start=1):
        block: list = [
            _para(f"{index}. {finding['title']}", styles["h2"]),
            _para(
                f"Severity: {finding['severity']} | Scanner: {finding['source']} | Rule: {finding['rule_id']} | "
                f"Category: {finding['category']} | Confidence: {finding['confidence']} | "
                f"OWASP: {finding.get('owasp', 'Unmapped')} | Human status: {finding['human_status']}"
                + (f" | CWE-{finding['cwe_id']}" if finding.get("cwe_id") else ""),
                styles["small"],
            ),
            _para(f"Endpoint: {finding['method']} {finding['endpoint']}", styles["body"]),
        ]
        if finding.get("parameter"):
            block.append(_para(f"Parameter: {finding['parameter']}", styles["body"]))

        block.append(Paragraph("Original scanner output", styles["h3"]))
        block.append(_para(finding["description"] or "(no scanner description)", styles["body"]))
        block.append(Paragraph("Observable evidence", styles["h3"]))
        block.append(_para(finding["evidence"] or "(no evidence captured)", styles["code"]))
        block.append(Paragraph("Recommended remediation", styles["h3"]))
        block.append(_para(finding["remediation"] or "No remediation text supplied by the scanner.", styles["body"]))
        if finding.get("human_notes"):
            block.append(Paragraph("Human review notes", styles["h3"]))
            block.append(_para(finding["human_notes"], styles["body"]))
        advice = finding.get("remediation_advice")
        if advice and advice.get("status") == "completed":
            story.append(KeepTogether(block[:4]))
            story.extend(block[4:])
            story.append(Paragraph("AI remediation proposal (review required)", styles["h3"]))
            story.append(
                _para(
                    f"Proposed by {advice.get('model') or 'a local Ollama model'} in {advice.get('language')}. "
                    "Nothing was changed automatically; a human must review, test and approve every step.",
                    styles["small"],
                )
            )
            story.append(_para(f"<b>Explanation.</b> {advice.get('explanation')}", styles["body"]))
            story.append(_para(f"<b>Root cause.</b> {advice.get('root_cause')}", styles["body"]))
            story.append(_para(f"<b>Risk.</b> {advice.get('risk')}", styles["body"]))
            for step in advice.get("remediation_steps") or []:
                story.append(_para(f"- {step}", styles["bullet"]))
            if advice.get("before_code"):
                story.append(_para("Before (illustrative)", styles["small"]))
                story.append(_para(advice["before_code"], styles["code"]))
            if advice.get("after_code"):
                story.append(_para("After (illustrative)", styles["small"]))
                story.append(_para(advice["after_code"], styles["code"]))
            for step in advice.get("verification_steps") or []:
                story.append(_para(f"- Verify: {step}", styles["bullet"]))
        else:
            story.append(KeepTogether(block[:4]))
            story.extend(block[4:])

        ai = finding.get("ai")
        if ai and ai.get("status") == "completed":
            story.append(Paragraph("AI assessed (not human verified)", styles["h3"]))
            story.append(
                _para(
                    f"Model: {ai.get('model') or 'local Ollama model'}. Advisory only; may be incomplete or wrong. "
                    "It does not change the scanner severity and does not confirm the finding.",
                    styles["small"],
                )
            )
            story.append(_para(f"<b>Summary.</b> {ai.get('summary')}", styles["body"]))
            if ai.get("observed_facts"):
                for fact in ai["observed_facts"]:
                    story.append(_para(f"- {fact}", styles["bullet"]))
            story.append(_para(f"<b>Assessment.</b> {ai.get('assessment')}", styles["body"]))
            story.append(
                _para(
                    f"Evidence support: {ai.get('evidence_support')} | AI severity recommendation: "
                    f"{ai.get('severity_recommendation')} (distinct from scanner severity {finding['severity']})",
                    styles["small"],
                )
            )
            if ai.get("remediation_steps"):
                story.append(Paragraph("Suggested remediation steps", styles["h3"]))
                for step in ai["remediation_steps"]:
                    story.append(_para(f"- {step}", styles["bullet"]))
            if ai.get("verification_steps"):
                story.append(Paragraph("Safe verification steps", styles["h3"]))
                for step in ai["verification_steps"]:
                    story.append(_para(f"- {step}", styles["bullet"]))
            if ai.get("limitations"):
                story.append(Paragraph("Uncertainty and limitations", styles["h3"]))
                for item in ai["limitations"]:
                    story.append(_para(f"- {item}", styles["bullet"]))
            if ai.get("references"):
                story.append(Paragraph("References used", styles["h3"]))
                for ref in ai["references"]:
                    story.append(_para(f"- {ref.get('title')}: {ref.get('url')}", styles["small"]))
        elif ai:
            story.append(_para(f"AI analysis status: {ai.get('status')}. {ai.get('error_message') or ''}", styles["small"]))
        story.append(Spacer(1, 10))

    # --- references ---
    story.append(PageBreak())
    story.append(Paragraph("5. References", styles["h1"]))
    for label, url in [
        ("OWASP Web Security Testing Guide", "https://owasp.org/www-project-web-security-testing-guide/"),
        ("OWASP Cheat Sheet Series", "https://cheatsheetseries.owasp.org/"),
        ("OWASP ZAP alert documentation", "https://www.zaproxy.org/docs/alerts/"),
        ("MITRE Common Weakness Enumeration", "https://cwe.mitre.org/"),
        ("OWASP Juice Shop", "https://github.com/juice-shop/juice-shop"),
    ]:
        story.append(_para(f"- {label}: {url}", styles["small"]))

    story.append(Paragraph("Appendix: recorded scanner configuration", styles["h2"]))
    import json

    story.append(_para(json.dumps(scan.get("scanner_config") or {}, indent=2), styles["code"]))
    story.append(
        _para(
            "This report documents a passive assessment of an authorised application. It is not a "
            "certification and must not be represented as proof that the application is secure.",
            styles["small"],
        )
    )

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    data = buffer.getvalue()
    buffer.close()

    if settings is not None and scan_id:
        _, pdf_path = report_paths(settings, scan_id)
        try:
            pdf_path.write_bytes(data)
        except OSError as exc:  # pragma: no cover - depends on the host filesystem
            logger.warning("Could not archive PDF report at %s: %s", pdf_path, exc)
    return data
