"""Tests for PDF report generation.

The PDF mirrors the HTML report and is built from untrusted scanner data, so the
escaping helper and the archive path are worth pinning even though the bytes
themselves are not asserted.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.reports.html_report import report_paths
from app.reports.pdf_report import _safe, build_pdf_report


def _scan() -> SimpleNamespace:
    created = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    return SimpleNamespace(
        id="a" * 32,
        target_id="juice-shop",
        target_label="OWASP Juice Shop",
        target_url_display="http://localhost:3000",
        target_url_internal="http://127.0.0.1:3000",
        mode="passive",
        status="completed",
        created_at=created,
        started_at=created,
        finished_at=created + timedelta(seconds=30),
        scanner_config={},
        summary={},
        ai_status="pending",
        ai_model=None,
        error_message=None,
        warning_message=None,
    )


def _context(settings, **scan_overrides) -> dict:
    from app.reports.context import build_report_context

    scan = _scan()
    for key, value in scan_overrides.items():
        setattr(scan, key, value)
    return build_report_context(scan, [], settings)


# --- _safe -----------------------------------------------------------------


def test_safe_escapes_xml_metacharacters() -> None:
    assert _safe("<b> & </b>") == "&lt;b&gt; &amp; &lt;/b&gt;"


def test_safe_turns_none_into_an_empty_string() -> None:
    assert _safe(None) == ""


def test_safe_replaces_characters_the_base_fonts_cannot_show() -> None:
    # The CJK character is not representable in cp1252 and must not crash.
    assert _safe("café 漢").startswith("café")


def test_safe_keeps_plain_text_unchanged() -> None:
    assert _safe("Content-Security-Policy header absent") == "Content-Security-Policy header absent"


# --- build_pdf_report ------------------------------------------------------


def test_build_pdf_returns_a_pdf_document(settings) -> None:
    data = build_pdf_report(_context(settings))
    assert data.startswith(b"%PDF")
    assert len(data) > 1000


def test_build_pdf_survives_hostile_evidence(settings) -> None:
    context = _context(settings)
    context["findings"] = [
        {
            "id": "f" * 32,
            "short_id": "f" * 8,
            "title": "<script>alert(1)</script>",
            "rule_id": "X",
            "source": "python",
            "category": "other",
            "endpoint": "http://localhost:3000/",
            "method": "GET",
            "parameter": None,
            "severity": "Low",
            "confidence": "High",
            "cwe_id": None,
            "wasc_id": None,
            "reference_url": None,
            "owasp": "Unmapped",
            "evidence": "<img src=x onerror=alert(1)>",
            "description": "<b>bold</b>",
            "remediation": "Do the thing & verify.",
            "human_status": "unreviewed",
            "human_notes": None,
            "remediation_advice": None,
            "ai": None,
        }
    ]
    data = build_pdf_report(context)
    assert data.startswith(b"%PDF")


def test_build_pdf_archives_a_copy_when_a_scan_id_is_given(settings) -> None:
    data = build_pdf_report(_context(settings), settings, "c" * 32)
    _, pdf_path = report_paths(settings, "c" * 32)
    assert pdf_path.exists()
    assert pdf_path.read_bytes() == data


def test_build_pdf_without_a_scan_id_does_not_archive(settings) -> None:
    build_pdf_report(_context(settings), settings, "")
    html_path, pdf_path = report_paths(settings, "d" * 32)
    assert not pdf_path.exists()
