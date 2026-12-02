from __future__ import annotations

import socket

import pytest

from app.config import Settings
from app.constants import Severity
from app.scanner.custom_checks import (
    HttpResponse,
    TargetUnreachableError,
    analyse_response,
    check_cache_configuration,
    check_cookies,
    check_cors,
    check_error_configuration,
    check_information_disclosure,
    check_security_headers,
    parse_set_cookie,
    preview_requests,
    run_custom_checks,
)
from app.scanner.scope_guard import build_custom_target, build_targets

GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'; script-src 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "x-frame-options": "SAMEORIGIN",
}


def response(headers: dict | None = None, *, scheme_status: int = 200, body: str = "<html>ok</html>", cookies=None, path="/"):
    merged = {"content-type": "text/html; charset=utf-8"}
    if headers:
        merged.update({key.lower(): value for key, value in headers.items()})
    return HttpResponse(
        url=f"http://127.0.0.1:3000{path}",
        status_code=scheme_status,
        headers=merged,
        body=body,
        set_cookies=cookies or [],
    )


def rule_ids(findings):
    return {finding.rule_id for finding in findings}


def test_missing_security_headers_are_all_reported():
    findings = check_security_headers(response(), "http")
    assert rule_ids(findings) == {"PY-HDR-001", "PY-HDR-003", "PY-HDR-004", "PY-HDR-005"}
    assert all(finding.source == "python" for finding in findings)


def test_rule_cwe_identifiers_are_numeric_like_zap():
    from app.scanner.custom_checks import RULES

    for rule_id, meta in RULES.items():
        if meta.cwe_id is not None:
            assert meta.cwe_id.isdigit(), f"{rule_id} must store a bare CWE number, got {meta.cwe_id!r}"


def test_complete_headers_produce_no_header_findings():
    findings = check_security_headers(response(GOOD_HEADERS), "https")
    assert findings == []


def test_hsts_only_checked_over_https():
    http_findings = check_security_headers(response(GOOD_HEADERS), "http")
    assert "PY-HDR-002" not in rule_ids(http_findings)


def test_hsts_max_age_zero_flagged():
    headers = dict(GOOD_HEADERS)
    headers["strict-transport-security"] = "max-age=0"
    findings = check_security_headers(response(headers), "https")
    assert "PY-HDR-002" in rule_ids(findings)


def test_csp_via_meta_tag_is_recognised():
    body = '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head></html>'
    findings = check_security_headers(response(body=body), "http")
    assert "PY-HDR-001" not in rule_ids(findings)


def test_frame_ancestors_satisfies_clickjacking_check():
    headers = {"content-type": "text/html", "content-security-policy": "default-src 'self'; frame-ancestors 'none'"}
    findings = check_security_headers(response(headers), "http")
    assert "PY-HDR-005" not in rule_ids(findings)


def test_cookie_missing_httponly_and_secure():
    findings = check_cookies(response(cookies=["session=abc123; Path=/; SameSite=Lax"]), "http")
    ids = rule_ids(findings)
    assert "PY-CKI-001" in ids
    assert "PY-CKI-002" in ids
    assert "PY-CKI-003" not in ids
    secure_finding = next(f for f in findings if f.rule_id == "PY-CKI-002")
    assert secure_finding.severity == Severity.LOW  # plaintext transport downgrades severity


def test_cookie_secure_severity_is_medium_on_https():
    findings = check_cookies(response(cookies=["sid=abc; Path=/; HttpOnly; SameSite=Lax"]), "https")
    assert rule_ids(findings) == {"PY-CKI-002"}
    assert findings[0].severity == Severity.MEDIUM


def test_samesite_none_without_secure_flagged():
    findings = check_cookies(
        response(cookies=["sid=abc; Path=/; HttpOnly; SameSite=None"]), "https"
    )
    ids = rule_ids(findings)
    assert "PY-CKI-003" in ids
    samesite_finding = next(f for f in findings if f.rule_id == "PY-CKI-003")
    assert samesite_finding.severity == Severity.MEDIUM


def test_cookie_value_is_redacted_in_evidence():
    secret = "eyJhbGciOiJIUzI1NiJ9.SECRETPAYLOAD.SIGNATUREVALUE"
    findings = check_cookies(response(cookies=[f"session={secret}; Path=/"]), "http")
    assert findings
    for finding in findings:
        assert secret not in finding.evidence


def test_parse_set_cookie():
    name, attributes = parse_set_cookie("sid=abc; Path=/; HttpOnly; SameSite=Strict")
    assert name == "sid"
    assert "httponly" in attributes
    assert attributes["samesite"] == "Strict"


def test_duplicate_flags_do_not_crash():
    findings = check_cookies(response(cookies=["sid=abc; HttpOnly; HttpOnly; Secure; SameSite=Lax"]), "https")
    assert findings == []


def test_information_disclosure_headers():
    findings = check_information_disclosure(
        response({"server": "nginx/1.18.0", "x-powered-by": "Express"})
    )
    assert rule_ids(findings) == {"PY-INF-001", "PY-INF-002"}


def test_generic_server_header_not_flagged():
    findings = check_information_disclosure(response({"server": "nginx"}))
    assert findings == []


def test_cache_observation_for_api_path():
    findings = check_cache_configuration(response(path="/rest/products/search?q=apple"))
    assert rule_ids(findings) == {"PY-CAC-001"}

    headers = {"content-type": "application/json", "cache-control": "no-store"}
    findings = check_cache_configuration(response(headers, path="/rest/products"))
    assert findings == []


def test_cache_observation_skipped_for_static_html():
    findings = check_cache_configuration(response(path="/"))
    assert findings == []


def test_server_error_observed():
    findings = check_error_configuration(response(scheme_status=500))
    assert rule_ids(findings) == {"PY-ERR-001"}


def test_stack_trace_marker_detected():
    body = "<html>Traceback (most recent call last): File app.py</html>"
    findings = check_error_configuration(response(body=body, scheme_status=500))
    assert {"PY-ERR-001", "PY-ERR-002"}.issubset(rule_ids(findings))


def test_json_response_skips_browser_header_checks():
    findings = analyse_response(
        response({"content-type": "application/json"}, path="/api/Products", body='{"Products": []}'), "http"
    )
    assert "PY-HDR-001" not in rule_ids(findings)
    assert "PY-TRN-001" in rule_ids(findings)


def test_run_custom_checks_uses_only_approved_paths():
    target = build_targets(
        [
            {
                "id": "juice-shop",
                "label": "Juice Shop",
                "description": "lab",
                "docker_url": "http://juice-shop:3000",
                "native_url": "http://127.0.0.1:3000",
                "display_url": "http://localhost:3000",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_port": 3000,
                "safe_check_paths": ["/", "/rest/products/search?q=apple"],
            }
        ]
    )["juice-shop"]
    requested: list[str] = []

    def fetcher(url: str) -> HttpResponse:
        requested.append(url)
        return HttpResponse(url=url, status_code=200, headers={"content-type": "text/html"}, body="<html></html>")

    findings = run_custom_checks(target, "native", Settings(), fetcher=fetcher)
    assert requested == [
        "http://127.0.0.1:3000/",
        "http://127.0.0.1:3000/rest/products/search?q=apple",
    ]
    assert findings

    # The transport observation belongs to the origin, not to each path.
    assert [finding.rule_id for finding in findings].count("PY-TRN-001") == 1


def test_run_custom_checks_does_not_duplicate_custom_path_prefix(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    target = build_custom_target("https://example.com:8443/admin")
    requested: list[str] = []

    def fetcher(url: str) -> HttpResponse:
        requested.append(url)
        return HttpResponse(url=url, status_code=200, headers={"content-type": "text/html"}, body="<html></html>")

    findings = run_custom_checks(target, "native", Settings(), fetcher=fetcher)

    assert requested == ["https://example.com:8443/admin"]
    assert preview_requests(target, "native") == ["https://example.com:8443/admin"]
    assert findings


def cors_response(allow_origin: str, credentials: str | None = None) -> HttpResponse:
    headers = {"content-type": "application/json", "access-control-allow-origin": allow_origin}
    if credentials is not None:
        headers["access-control-allow-credentials"] = credentials
    return HttpResponse(url="http://127.0.0.1:3000/", status_code=200, headers=headers, body="{}")


def test_cors_reflected_origin_with_credentials_is_medium():
    findings = check_cors(cors_response("https://sentinelai.invalid", "true"), "https://sentinelai.invalid")

    assert [finding.rule_id for finding in findings] == ["PY-COR-001"]
    assert findings[0].severity == Severity.MEDIUM


def test_cors_wildcard_without_credentials_is_informational():
    findings = check_cors(cors_response("*"), "https://sentinelai.invalid")

    assert [finding.rule_id for finding in findings] == ["PY-COR-001"]
    assert findings[0].severity == Severity.INFORMATIONAL


def test_cors_specific_third_party_origin_is_not_reported():
    assert check_cors(cors_response("https://app.example.com"), "https://sentinelai.invalid") == []


def test_cors_absent_header_is_not_reported():
    response = HttpResponse(url="http://127.0.0.1:3000/", status_code=200, headers={}, body="")
    assert check_cors(response, "https://sentinelai.invalid") == []


def test_deep_checks_send_exactly_one_origin_probe():
    target = build_targets(
        [
            {
                "id": "juice-shop",
                "label": "Juice Shop",
                "description": "lab",
                "docker_url": "http://juice-shop:3000",
                "native_url": "http://127.0.0.1:3000",
                "display_url": "http://localhost:3000",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_port": 3000,
                "safe_check_paths": ["/"],
            }
        ]
    )["juice-shop"]
    cors_calls: list[tuple[str, dict[str, str]]] = []

    def fetcher(url: str) -> HttpResponse:
        return HttpResponse(
            url=url, status_code=200, headers={"content-type": "text/html"}, body="<html></html>"
        )

    def cors_fetcher(url: str, headers: dict[str, str]) -> HttpResponse:
        cors_calls.append((url, headers))
        return cors_response(headers["Origin"], "true")

    deep = run_custom_checks(
        target, "native", Settings(), fetcher=fetcher, depth="deep", cors_fetcher=cors_fetcher
    )
    assert len(cors_calls) == 1
    assert cors_calls[0] == ("http://127.0.0.1:3000/", {"Origin": "https://sentinelai.invalid"})
    assert any(finding.rule_id == "PY-COR-001" for finding in deep)

    cors_calls.clear()
    run_custom_checks(target, "native", Settings(), fetcher=fetcher, cors_fetcher=cors_fetcher)
    assert cors_calls == [], "standard depth must not send a CORS probe"


def test_run_custom_checks_reports_unreachable_target():
    target = build_targets(
        [
            {
                "id": "juice-shop",
                "label": "Juice Shop",
                "description": "lab",
                "docker_url": "http://juice-shop:3000",
                "native_url": "http://127.0.0.1:3000",
                "display_url": "http://localhost:3000",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_port": 3000,
                "safe_check_paths": ["/"],
            }
        ]
    )["juice-shop"]

    def failing(url: str) -> HttpResponse:
        return HttpResponse(url=url, status_code=0, headers={}, request_error="ConnectionError")

    with pytest.raises(TargetUnreachableError) as excinfo:
        run_custom_checks(target, "native", Settings(), fetcher=failing)
    assert "Could not reach" in str(excinfo.value)
