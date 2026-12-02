from __future__ import annotations

from app.scanner.custom_checks import CheckFinding
from app.scanner.normalizer import (
    deduplicate,
    endpoint_from_url,
    normalize_python_check,
    normalize_zap_alert,
    summarise,
)


def zap_alert(**overrides):
    alert = {
        "site": "http://juice-shop:3000",
        "name": "Content Security Policy (CSP) Header Not Set",
        "pluginId": "10038",
        "risk": "Medium",
        "riskdesc": "Medium (High)",
        "confidence": "High",
        "cweid": "693",
        "wascid": "15",
        "description": "CSP is missing.",
        "solution": "Set a CSP.",
        "reference": "https://www.zaproxy.org/docs/alerts/10038/\nhttps://example.com/other",
        "instances": [
            {
                "uri": "http://juice-shop:3000/",
                "method": "GET",
                "param": "",
                "attack": "",
                "evidence": "<html>",
            }
        ],
    }
    alert.update(overrides)
    return alert


def python_check(**overrides):
    base = dict(
        rule_id="PY-HDR-003",
        title="X-Content-Type-Options header is missing",
        category="Security headers",
        endpoint="/",
        severity="Low",
        confidence="high",
        evidence="GET / -> 200",
        description="missing nosniff",
        remediation="add nosniff",
        reference_url="https://cheatsheetseries.owasp.org/",
        cwe_id="CWE-693",
    )
    base.update(overrides)
    return CheckFinding(**base)


def test_zap_alert_normalised_with_scanner_facts():
    findings = normalize_zap_alert(zap_alert())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.source == "zap"
    assert finding.rule_id == "ZAP-10038"
    assert finding.severity == "Medium"
    assert finding.endpoint == "/"
    assert finding.cwe_id == "693"
    assert finding.reference_url == "https://www.zaproxy.org/docs/alerts/10038/"
    assert finding.zap_plugin_id == "10038"
    assert finding.dedup_hash


def test_riskdesc_parsing_prefers_first_token():
    findings = normalize_zap_alert(zap_alert(riskdesc="High (Medium)", risk="High"))
    assert findings[0].severity == "High"


def test_multiple_instances_become_multiple_findings():
    alert = zap_alert()
    alert["instances"] = [
        {"uri": "http://juice-shop:3000/", "method": "GET", "evidence": "a"},
        {"uri": "http://juice-shop:3000/rest/user/login", "method": "POST", "evidence": "b"},
    ]
    findings = normalize_zap_alert(alert)
    assert {finding.endpoint for finding in findings} == {"/", "/rest/user/login"}


def test_duplicate_findings_are_removed():
    alert = zap_alert()
    first = normalize_zap_alert(alert)
    second = normalize_zap_alert(alert)
    assert len(deduplicate(first + second)) == 1


def test_same_rule_different_parameter_not_deduplicated():
    alert = zap_alert()
    alert["instances"] = [
        {"uri": "http://juice-shop:3000/search", "method": "GET", "param": "q", "evidence": "reflection"},
        {"uri": "http://juice-shop:3000/search", "method": "GET", "param": "id", "evidence": "reflection"},
    ]
    findings = deduplicate(normalize_zap_alert(alert))
    assert len(findings) == 2


def test_python_finding_normalisation_preserves_severity():
    finding = normalize_python_check(python_check())
    assert finding.source == "python"
    assert finding.severity == "Low"
    assert finding.severity_rank == 3
    assert finding.reference_url.startswith("https://")


def test_zap_and_python_findings_do_not_collide():
    zap_findings = normalize_zap_alert(zap_alert())
    python_findings = [normalize_python_check(python_check())]
    combined = deduplicate(zap_findings + python_findings)
    assert len(combined) == 2
    assert combined[0].severity == "Medium"  # sorted by severity first


def test_endpoint_normalisation_strips_host_and_query_values_kept():
    assert endpoint_from_url("http://juice-shop:3000/rest/products/search?q=apple") == (
        "/rest/products/search?q=apple"
    )
    assert endpoint_from_url("http://juice-shop:3000/") == "/"


def test_sensitive_query_values_redacted_in_endpoint():
    endpoint = endpoint_from_url("http://localhost:3000/api?token=abc123&name=bob")
    assert "abc123" not in endpoint
    assert "name=bob" in endpoint


def test_summary_counts_severities_categories_and_sources():
    findings = normalize_zap_alert(zap_alert()) + [normalize_python_check(python_check())]
    summary = summarise(findings)
    assert summary["total"] == 2
    assert summary["by_severity"]["Medium"] == 1
    assert summary["by_severity"]["Low"] == 1
    assert summary["by_source"] == {"zap": 1, "python": 1}


def test_alert_without_plugin_id_gets_stable_rule_id():
    findings = normalize_zap_alert(zap_alert(pluginId=""))
    assert findings[0].rule_id == "ZAP-ALERT"


def test_long_evidence_is_truncated():
    findings = normalize_zap_alert(zap_alert())
    long_finding = normalize_python_check(python_check(evidence="A" * 20000))
    assert len(long_finding.evidence) < 6000
    assert findings[0].evidence


def test_normalize_cwe_id_accepts_both_spellings():
    from app.constants import normalize_cwe_id

    assert normalize_cwe_id("CWE-693") == "693"
    assert normalize_cwe_id("693") == "693"
    assert normalize_cwe_id(None) is None
    assert normalize_cwe_id("  ") is None
