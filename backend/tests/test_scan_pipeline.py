"""End-to-end scan pipeline tests with every network call mocked.

These tests exercise the real orchestration code: scope validation, custom
checks, ZAP result handling, normalisation, de-duplication, persistence, AI
triage and report generation - but no packet ever leaves the process.
"""

from __future__ import annotations

import socket
import threading
import time
import uuid

import pytest
from app.config import Settings
from app.main import create_app
from app.models import AiAnalysis, Finding, Scan
from app.scanner.custom_checks import CheckFinding
from app.scanner.zap_engine import ZapScanResult, ZapUnavailableError
from app.services.scan_service import ScanConflictError
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from tests.conftest import FakeProvider, make_settings, wait_for_scan


def check(rule_id="PY-HDR-001", title="Content-Security-Policy header is missing", severity="Medium", evidence=None):
    return CheckFinding(
        rule_id=rule_id,
        title=title,
        category="Security headers",
        endpoint="/",
        severity=severity,
        confidence="high",
        evidence=evidence or "GET / -> HTTP 200\n(no CSP header)",
        description="A defence-in-depth header is missing.",
        remediation="Add the header.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        cwe_id="CWE-693",
    )


class FakeZapClient:
    def __init__(self, alerts=None, error=None):
        self.alerts = alerts or []
        self.error = error
        self.calls = 0

    def run_passive_scan(self, base_url, cancel_check=None, progress=None, extra_deadline=None):
        self.calls += 1
        if self.error:
            raise self.error
        if progress:
            progress(70, "fake ZAP crawl")
        return ZapScanResult(
            base_url=base_url,
            alerts=self.alerts,
            version="2.15.0",
            warnings=["ZAP passive scan completed (fake)."],
        )

    def stop_all_scans(self):
        return None


def zap_alert():
    return {
        "site": "http://127.0.0.1:3000",
        "name": "SQL Injection",
        "pluginId": "40018",
        "risk": "High",
        "confidence": "Medium",
        "cweid": "89",
        "description": "Possible SQL injection.",
        "solution": "Use parameterised queries.",
        "reference": "https://www.zaproxy.org/docs/alerts/40018/",
        "instances": [{"uri": "http://127.0.0.1:3000/rest/products/search?q=x", "method": "GET", "param": "q"}],
    }


@pytest.fixture()
def client_factory(monkeypatch, tmp_path):
    def fake_checks(
        target, mode, settings, fetcher=None, deadline=None, depth="standard", cors_fetcher=None
    ):
        secret_check = check(
            evidence="GET / -> HTTP 200\nAuthorization: Bearer SUPERSECRETTOKEN123"
        )
        return [
            secret_check,
            secret_check,  # identical duplicate -> de-duplicated
            check(rule_id="PY-CKI-001", title="Cookie is missing the HttpOnly flag", severity="Medium"),
        ]

    monkeypatch.setattr("app.services.scan_service.run_custom_checks", fake_checks)

    created: list = []

    def build(*, provider=None, zap_factory=None, ai_enabled=True, **overrides):
        settings = make_settings(tmp_path, ai_enabled=ai_enabled, **overrides)
        application = create_app(settings=settings, zap_factory=zap_factory, provider=provider)
        created.append(application)
        return TestClient(application)

    yield build

    for application in created:
        application.state.scans.shutdown()


def test_full_passive_scan_pipeline(client_factory):
    provider = FakeProvider()
    client = client_factory(provider=provider, zap_factory=lambda: FakeZapClient(alerts=[zap_alert()]))

    with client:
        response = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "passive"})
        assert response.status_code == 201, response.text
        scan_id = response.json()["id"]

        final = wait_for_scan(client, scan_id)
        assert final["status"] == "completed", final
        assert final["progress"] == 100
        # 3 python checks - 1 duplicate + 1 ZAP alert = 3 unique findings.
        assert final["findings_total"] == 3
        assert final["severity_counts"]["high"] == 1
        assert final["severity_counts"]["medium"] == 2
        assert final["ai_status"] == "completed"
        assert final["ai_model"] == "qwen2.5:1.5b-instruct"

        findings = client.get(f"/api/scans/{scan_id}/findings").json()["items"]
        assert len(findings) == 3
        assert {finding["source"] for finding in findings} == {"zap", "python"}

        high = next(finding for finding in findings if finding["severity"] == "High")
        assert high["rule_id"] == "ZAP-40018"

        # AI analyses are stored separately and do not overwrite scanner severity.
        with client.app.state.db.session() as session:
            assert session.execute(select(func.count()).select_from(AiAnalysis)).scalar_one() == 3
            stored = session.get(Finding, high["id"])
            assert stored.severity == "High"
            assert stored.analysis is not None
            assert stored.analysis.severity_recommendation == "Low"

        detail = client.get(f"/api/findings/{high['id']}").json()
        assert detail["severity"] == "High"
        assert detail["analysis"]["status"] == "completed"
        assert detail["analysis"]["severity_recommendation"] == "Low"

        # A redacted credential must never reach the model prompt.
        prompts = "\n".join(user for _system, user in provider.calls)
        assert "SUPERSECRETTOKEN123" not in prompts
        assert "REDACTED" in prompts

        # Both report formats work on real stored data.
        html = client.get(f"/api/scans/{scan_id}/report/html")
        assert html.status_code == 200
        assert "AI assessed" in html.text
        assert "ZAP-40018" in html.text
        pdf = client.get(f"/api/scans/{scan_id}/report/pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF")

        dashboard = client.get("/api/dashboard").json()
        assert dashboard["totals"]["completed"] == 1
        assert dashboard["totals"]["findings"] == 3


def test_custom_target_pipeline_persists_authorisation(client_factory, monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    provider = FakeProvider()
    client = client_factory(provider=provider, zap_factory=lambda: FakeZapClient(alerts=[]))

    with client:
        response = client.post(
            "/api/scans",
            json={
                "target_id": "custom",
                "target_url": "example.com",
                "mode": "passive",
                "authorization_confirmed": True,
                "authorization_notes": "Written permission on file",
            },
        )
        assert response.status_code == 201, response.text
        scan_id = response.json()["id"]
        assert response.json()["target_url"] == "https://example.com/"
        assert response.json()["target_kind"] == "custom"
        assert response.json()["authorization_confirmed"] is True

        final = wait_for_scan(client, scan_id)

        assert final["status"] == "completed", final
        assert final["findings_total"] == 2
        assert provider.calls  # AI still runs for custom targets

        with client.app.state.db.session() as session:
            scan = session.get(Scan, scan_id)
            assert scan.target_url_internal == "https://example.com/"
            assert scan.scanner_config["target_kind"] == "custom"
            authorization = scan.scanner_config["authorization"]
            assert authorization["confirmed"] is True
            assert authorization["kind"] == "custom"
            assert authorization["statement"] == "operator-attested-full-authorization"
            assert authorization["notes"] == "Written permission on file"

        report = client.get(f"/api/scans/{scan_id}/report/html")
        assert report.status_code == 200
        assert "Authorisation attestation" in report.text
        assert "authorised" in report.text
        assert "Only the user-supplied target" in report.text
        assert "one host, port and path prefix" in report.text


def test_custom_port_and_path_scope_filters_zap_alerts(client_factory, monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    alerts = [
        {
            "site": "https://example.com:8443",
            "name": "Server Leaks Version Information",
            "pluginId": "10037",
            "risk": "Low",
            "confidence": "Medium",
            "instances": [{"uri": "https://example.com:8443/admin/users", "method": "GET"}],
        },
        {
            "site": "https://example.com:8443",
            "name": "Out of scope alert",
            "pluginId": "99999",
            "risk": "High",
            "confidence": "Low",
            "instances": [{"uri": "https://example.com:8443/administrator", "method": "GET"}],
        },
    ]
    provider = FakeProvider()
    client = client_factory(provider=provider, zap_factory=lambda: FakeZapClient(alerts=alerts))

    with client:
        response = client.post(
            "/api/scans",
            json={
                "target_id": "custom",
                "target_url": "https://example.com:8443/admin",
                "mode": "passive",
                "authorization_confirmed": True,
            },
        )
        assert response.status_code == 201, response.text
        scan_id = response.json()["id"]
        assert response.json()["target_url"] == "https://example.com:8443/admin"

        final = wait_for_scan(client, scan_id)
        assert final["status"] == "completed", final
        # Two unique Python checks plus the one in-scope ZAP alert.
        assert final["findings_total"] == 3

        with client.app.state.db.session() as session:
            scan = session.get(Scan, scan_id)
            assert scan.target_url_internal == "https://example.com:8443/admin"
            assert scan.scanner_config["allow_private_targets"] is False

        report = client.get(f"/api/scans/{scan_id}/report/html")
        assert report.status_code == 200
        assert "one host, port and path prefix" in report.text


def test_scan_completes_when_ai_is_unavailable(client_factory):
    provider = FakeProvider(available=False)
    client = client_factory(provider=provider, zap_factory=lambda: FakeZapClient(alerts=[zap_alert()]))

    with client:
        scan_id = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "passive"}).json()["id"]
        final = wait_for_scan(client, scan_id)

    assert final["status"] == "completed"
    assert final["ai_status"] == "unavailable"
    assert final["findings_total"] == 3
    assert "model service unavailable" in (final["warning_message"] or "")
    assert provider.calls == []


def test_scan_fails_clearly_when_zap_is_unavailable(client_factory):
    client = client_factory(
        provider=FakeProvider(),
        zap_factory=lambda: FakeZapClient(error=ZapUnavailableError("ZAP is not reachable at http://zap:8080")),
    )

    with client:
        scan_id = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "passive"}).json()["id"]
        final = wait_for_scan(client, scan_id)
        findings = client.get(f"/api/scans/{scan_id}/findings").json()

    assert final["status"] == "failed"
    assert "ZAP is unavailable" in final["error_message"]
    assert "No findings were stored" in final["error_message"]
    assert findings["total"] == 0


def test_checks_only_mode_does_not_need_zap(client_factory):
    def exploding_factory():
        raise AssertionError("ZAP must not be used in checks_only mode")

    client = client_factory(provider=FakeProvider(), zap_factory=exploding_factory)

    with client:
        scan_id = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "checks_only"}).json()["id"]
        final = wait_for_scan(client, scan_id)

    assert final["status"] == "completed"
    assert final["findings_total"] == 2
    assert final["severity_counts"]["high"] == 0


def test_deep_depth_is_recorded_and_uses_the_deep_limits(client_factory):
    client = client_factory(zap_factory=lambda: FakeZapClient())

    with client:
        response = client.post(
            "/api/scans",
            json={"target_id": "juice-shop", "mode": "checks_only", "depth": "deep"},
        )
        assert response.status_code == 201, response.text
        payload = response.json()
        assert payload["depth"] == "deep"
        final = wait_for_scan(client, payload["id"])

        with client.app.state.db.session() as session:
            scan = session.get(Scan, payload["id"])
            assert scan.scanner_config["depth"] == "deep"
            assert (
                scan.scanner_config["limits"]["recon_max_pages"]
                == client.app.state.settings.deep_recon_max_pages
            )
            assert (
                scan.scanner_config["limits"]["max_requests"]
                == client.app.state.settings.deep_scan_max_requests
            )

    assert final["status"] == "completed"
    assert final["depth"] == "deep"


def test_depth_defaults_to_standard(client_factory):
    client = client_factory(zap_factory=lambda: FakeZapClient())
    with client:
        response = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "checks_only"})
        assert response.status_code == 201, response.text
        assert response.json()["depth"] == "standard"
        wait_for_scan(client, response.json()["id"])


def test_unknown_depth_is_rejected(client):
    response = client.post("/api/scans", json={"target_id": "juice-shop", "depth": "maximum"})
    assert response.status_code == 422


def test_one_active_scan_at_a_time(app):
    with app.state.db.session() as session:
        session.add(
            Scan(
                id=uuid.uuid4().hex,
                target_id="juice-shop",
                target_label="OWASP Juice Shop",
                target_url_display="http://localhost:3000",
                target_url_internal="http://127.0.0.1:3000",
                mode="passive",
                status="running",
                stage="Running",
                scanner_config={},
                summary={},
            )
        )
    with pytest.raises(ScanConflictError):
        app.state.scans.create_scan("juice-shop", "passive")


def test_cancel_queued_scan(app):
    scan_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        session.add(
            Scan(
                id=scan_id,
                target_id="juice-shop",
                target_label="OWASP Juice Shop",
                target_url_display="http://localhost:3000",
                target_url_internal="http://127.0.0.1:3000",
                mode="passive",
                status="queued",
                stage="Queued",
                scanner_config={},
                summary={},
            )
        )
    cancelled = app.state.scans.request_cancel(scan_id)
    assert cancelled.status == "cancelled"
    assert cancelled.finished_at is not None


def test_scope_violation_in_config_is_rejected(tmp_path):
    """A tampered approved-target file cannot be used to scan an external host."""
    targets_file = tmp_path / "targets.json"
    targets_file.write_text(
        '{"targets": [{"id": "juice-shop", "label": "x", "description": "x", '
        '"docker_url": "http://juice-shop:3000", "native_url": "https://example.com:3000", '
        '"display_url": "https://example.com:3000", "allowed_hosts": ["juice-shop", "localhost", "127.0.0.1"], '
        '"allowed_port": 3000, "safe_check_paths": ["/"]}]}',
        encoding="utf-8",
    )
    settings: Settings = make_settings(tmp_path, approved_targets_file=str(targets_file))
    application = create_app(settings=settings)
    try:
        with pytest.raises(Exception) as excinfo:
            application.state.scans.create_scan("juice-shop", "checks_only")
        assert "not part of the approved target scope" in str(excinfo.value)
    finally:
        application.state.scans.shutdown()


def test_ai_triage_does_not_block_scan_completion(client_factory):
    """The scan reaches "completed" while a slow local model is still working.

    This is what keeps ordinary scans inside the time budget: AI triage runs
    afterwards and updates the same scan row without changing its status.
    """
    started = threading.Event()
    release = threading.Event()

    class BlockingProvider(FakeProvider):
        def complete_json(self, system_prompt, user_prompt):
            started.set()
            release.wait(5)
            return super().complete_json(system_prompt, user_prompt)

    provider = BlockingProvider()
    client = client_factory(
        provider=provider,
        zap_factory=lambda: FakeZapClient(alerts=[zap_alert()]),
        ai_triage_async=True,
    )

    with client:
        response = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "passive"})
        assert response.status_code == 201, response.text
        scan_id = response.json()["id"]

        final = wait_for_scan(client, scan_id, timeout=5.0)
        assert final["status"] == "completed"
        assert final["ai_status"] == "pending"
        assert started.wait(5.0)

        release.set()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            payload = client.get(f"/api/scans/{scan_id}").json()
            if payload["ai_status"] == "completed":
                break
            time.sleep(0.05)
        assert payload["ai_status"] == "completed"
        # Progress and status belong to the scan, not to the background model.
        assert payload["progress"] == 100
        assert payload["status"] == "completed"
