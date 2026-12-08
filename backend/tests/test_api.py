from __future__ import annotations

import socket
import uuid

import pytest
from app.main import create_app
from app.models import Finding, Scan
from app.models.base import utcnow
from fastapi.testclient import TestClient

from tests.conftest import make_settings, wait_for_scan

PUBLIC_ADDRESS = "93.184.216.34"


def fake_dns(monkeypatch, *addresses: str) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses
        ],
    )

EVIDENCE = "GET / -> HTTP 200\nServer: nginx/1.18.0\n<script>alert('xss')</script>"


def seed_scan(app, *, status="completed", severity="High", human_status="unreviewed") -> tuple[str, str]:
    scan_id = uuid.uuid4().hex
    finding_id = uuid.uuid4().hex
    with app.state.db.session() as session:
        scan = Scan(
            id=scan_id,
            target_id="juice-shop",
            target_label="OWASP Juice Shop (bundled lab)",
            target_url_display="http://localhost:3000",
            target_url_internal="http://127.0.0.1:3000",
            mode="passive",
            status=status,
            stage="Completed",
            progress=100,
            created_at=utcnow(),
            started_at=utcnow(),
            finished_at=utcnow(),
            scanner_config={"mode": "passive", "zap": {"enabled": True}},
            summary={"total": 1, "by_severity": {severity: 1, "Critical": 0, "Medium": 0, "Low": 0, "Informational": 0}},
            ai_status="pending",
        )
        session.add(scan)
        session.flush()
        finding = Finding(
            id=finding_id,
            scan_id=scan_id,
            source="python",
            rule_id="PY-INF-001",
            title="Server banner discloses software version <script>alert(1)</script>",
            category="Information disclosure",
            endpoint="/",
            method="GET",
            severity=severity,
            severity_rank=1,
            confidence="medium",
            evidence=EVIDENCE,
            description="Version disclosure.",
            remediation="Hide the Server header.",
            reference_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
            cwe_id="CWE-200",
            dedup_hash=uuid.uuid4().hex,
            human_status=human_status,
        )
        session.add(finding)
        session.flush()
    return scan_id, finding_id


@pytest.fixture()
def seeded(app):
    return seed_scan(app)


def test_root_and_docs_available(client):
    assert client.get("/").json()["health"] == "/api/health"
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_health_reports_database_and_services(client):
    payload = client.get("/api/health").json()
    assert payload["status"] == "ok"
    assert payload["database"]["available"] is True
    assert payload["ai"]["available"] is False  # AI disabled in tests
    assert "zap" in payload


def test_config_exposes_targets_modes_and_limits(client):
    payload = client.get("/api/config").json()
    assert payload["lab_network_mode"] == "native"
    assert [target["id"] for target in payload["targets"]] == ["juice-shop"]
    assert payload["targets"][0]["display_url"] == "http://localhost:3000"
    assert {mode["id"] for mode in payload["modes"]} == {"passive", "checks_only"}
    assert payload["limits"]["max_requests"] > 0
    assert payload["custom_targets_allowed"] is True
    assert payload["targets"][0]["kind"] == "bundled"
    assert payload["ai_enabled"] is False
    assert payload["ai_triage_async"] is False


def test_dashboard_empty(client):
    payload = client.get("/api/dashboard").json()
    assert payload["totals"]["scans"] == 0
    assert payload["totals"]["findings"] == 0
    assert payload["recent_scans"] == []
    assert payload["ai_available"] is False


def test_dashboard_with_data(client, seeded):
    payload = client.get("/api/dashboard").json()
    assert payload["totals"]["scans"] == 1
    assert payload["totals"]["completed"] == 1
    assert payload["totals"]["findings"] == 1
    assert payload["severity_counts"]["high"] == 1
    assert payload["latest_scan"]["id"] == seeded[0]


def test_create_scan_rejects_unapproved_target(client):
    response = client.post("/api/scans", json={"target_id": "production-bank", "mode": "passive"})
    assert response.status_code == 400
    assert "approved target list" in response.json()["detail"]


def test_create_scan_rejects_free_form_url(client):
    response = client.post(
        "/api/scans",
        json={"target_id": "juice-shop", "mode": "passive", "url": "https://example.com"},
    )
    assert response.status_code == 422  # extra="forbid"


def test_create_scan_rejects_unknown_mode(client):
    response = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "active_full"})
    assert response.status_code == 422


def test_create_scan_requires_target_id(client):
    assert client.post("/api/scans", json={"mode": "passive"}).status_code == 422


def test_custom_scan_requires_explicit_authorisation(client):
    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": "https://example.com",
            "mode": "checks_only",
        },
    )
    assert response.status_code == 400
    assert "full authorisation" in response.json()["detail"].lower()


def test_custom_scan_requires_target_url(client):
    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "mode": "checks_only",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 400
    assert "domain or url" in response.json()["detail"].lower()


def test_custom_scan_rejects_private_dns_answer(client, monkeypatch):
    fake_dns(monkeypatch, "10.0.0.5")

    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": "example.com",
            "mode": "checks_only",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 400
    assert "non-public address" in response.json()["detail"].lower()


def test_custom_scan_accepts_authorised_public_target(client, monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)
    monkeypatch.setattr("app.services.scan_service.run_custom_checks", lambda *args, **kwargs: [])

    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": "example.com",
            "mode": "checks_only",
            "authorization_confirmed": True,
            "authorization_notes": "Ticket SEC-42",
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["target_kind"] == "custom"
    assert payload["authorization_confirmed"] is True
    assert payload["target_label"] == "Custom website: example.com"
    assert payload["target_url"] == "https://example.com/"

    final = wait_for_scan(client, payload["id"])
    assert final["status"] == "completed", final
    assert final["target_kind"] == "custom"

    with client.app.state.db.session() as session:
        scan = session.get(Scan, payload["id"])
        authorization = scan.scanner_config["authorization"]
        assert authorization["confirmed"] is True
        assert authorization["kind"] == "custom"
        assert authorization["notes"] == "Ticket SEC-42"
        assert authorization["confirmed_at"]
        assert scan.scanner_config["target_kind"] == "custom"
        assert scan.target_url_internal == "https://example.com/"


def test_custom_scan_accepts_custom_port_and_path(client, monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)
    monkeypatch.setattr("app.services.scan_service.run_custom_checks", lambda *args, **kwargs: [])

    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": "https://example.com:8443/admin",
            "mode": "checks_only",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["target_url"] == "https://example.com:8443/admin"
    assert payload["target_label"] == "Custom website: example.com:8443"

    final = wait_for_scan(client, payload["id"])
    assert final["status"] == "completed", final
    assert final["target_url"] == "https://example.com:8443/admin"


def test_custom_scan_accepts_public_ip_literal(client, monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)
    monkeypatch.setattr("app.services.scan_service.run_custom_checks", lambda *args, **kwargs: [])

    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": PUBLIC_ADDRESS,
            "mode": "checks_only",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["target_url"] == f"https://{PUBLIC_ADDRESS}/"

    # Let the background scan finish while the fake checks are still in place,
    # so no real network call is attempted after the monkeypatch is undone.
    final = wait_for_scan(client, payload["id"])
    assert final["status"] == "completed", final


def test_custom_scan_rejects_private_ip_without_opt_in(client):
    response = client.post(
        "/api/scans",
        json={
            "target_id": "custom",
            "target_url": "http://192.168.1.10:8080",
            "mode": "checks_only",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 400
    assert "allow_private_targets" in response.json()["detail"].lower()


def test_custom_scan_accepts_private_target_with_opt_in(tmp_path, monkeypatch):
    fake_dns(monkeypatch, "192.168.1.10")
    monkeypatch.setattr("app.services.scan_service.run_custom_checks", lambda *args, **kwargs: [])
    settings = make_settings(tmp_path, allow_private_targets=True)
    application = create_app(settings=settings)
    try:
        with TestClient(application) as client:
            assert client.get("/api/config").json()["private_targets_allowed"] is True
            response = client.post(
                "/api/scans",
                json={
                    "target_id": "custom",
                    "target_url": "http://192.168.1.10:8080",
                    "mode": "checks_only",
                    "authorization_confirmed": True,
                },
            )
            assert response.status_code == 201, response.text
            payload = response.json()
            assert payload["target_url"] == "http://192.168.1.10:8080/"
            # Wait for the scan to finish before the fake checks are removed.
            final = wait_for_scan(client, payload["id"])
            assert final["status"] == "completed", final
            with application.state.db.session() as session:
                scan = session.get(Scan, payload["id"])
                assert scan.scanner_config["allow_private_targets"] is True
    finally:
        application.state.scans.shutdown()


def test_custom_scan_rejects_metadata_address_with_opt_in(tmp_path):
    settings = make_settings(tmp_path, allow_private_targets=True)
    application = create_app(settings=settings)
    try:
        with TestClient(application) as client:
            response = client.post(
                "/api/scans",
                json={
                    "target_id": "custom",
                    "target_url": "http://169.254.169.254/latest/meta-data/",
                    "mode": "checks_only",
                    "authorization_confirmed": True,
                },
            )
            assert response.status_code == 400
            assert "metadata" in response.json()["detail"].lower()
    finally:
        application.state.scans.shutdown()


def test_custom_targets_can_be_disabled(tmp_path):
    settings = make_settings(tmp_path, allow_custom_targets=False)
    application = create_app(settings=settings)
    try:
        with TestClient(application) as client:
            assert client.get("/api/config").json()["custom_targets_allowed"] is False
            response = client.post(
                "/api/scans",
                json={
                    "target_id": "custom",
                    "target_url": "example.com",
                    "mode": "checks_only",
                    "authorization_confirmed": True,
                },
            )
            assert response.status_code == 400
            assert "disabled" in response.json()["detail"].lower()
    finally:
        application.state.scans.shutdown()


def test_scan_listing_and_404(client, seeded):
    payload = client.get("/api/scans").json()
    assert payload["total"] == 1
    assert payload["items"][0]["id"] == seeded[0]
    assert client.get("/api/scans/does-not-exist").status_code == 404
    filtered = client.get("/api/scans", params={"status": "failed"}).json()
    assert filtered["total"] == 0


def test_cancel_completed_scan_conflicts(client, seeded):
    response = client.post(f"/api/scans/{seeded[0]}/cancel")
    assert response.status_code == 409


def test_findings_list_and_filters(client, seeded):
    payload = client.get(f"/api/scans/{seeded[0]}/findings").json()
    assert payload["total"] == 1
    assert payload["items"][0]["ai_status"] == "pending"

    assert client.get(f"/api/scans/{seeded[0]}/findings", params={"severity": ["Low"]}).json()["filtered_total"] == 0
    assert client.get(f"/api/scans/{seeded[0]}/findings", params={"q": "Server banner"}).json()["filtered_total"] == 1
    assert client.get(f"/api/scans/{seeded[0]}/findings", params={"endpoint": "/"}).json()["filtered_total"] == 1
    assert client.get(f"/api/scans/{seeded[0]}/findings", params={"source": "zap"}).json()["filtered_total"] == 0
    assert client.get("/api/findings", params={"severity": ["High"]}).json()["filtered_total"] == 1
    assert client.get("/api/findings", params={"ai_status": "pending"}).json()["filtered_total"] == 1


def test_finding_filters_endpoint(client, seeded):
    payload = client.get("/api/findings/filters").json()
    assert "High" in payload["severities"]
    assert "Information disclosure" in payload["categories"]
    assert payload["scans"][0]["id"] == seeded[0]
    assert "confirmed" in payload["verification_statuses"]


def test_finding_detail(client, seeded):
    payload = client.get(f"/api/findings/{seeded[1]}").json()
    assert payload["rule_id"] == "PY-INF-001"
    assert payload["severity"] == "High"
    assert payload["analysis"] is None
    assert payload["scan"]["id"] == seeded[0]
    assert client.get("/api/findings/nope").status_code == 404


def test_analysis_unavailable_is_reported_not_faked(client, seeded):
    assert client.get(f"/api/findings/{seeded[1]}/analysis").status_code == 404
    response = client.post(f"/api/findings/{seeded[1]}/analysis")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "disabled"
    assert payload["summary"] is None
    assert "disabled" in payload["error_message"].lower()
    # The scanner finding is unchanged.
    finding = client.get(f"/api/findings/{seeded[1]}").json()
    assert finding["severity"] == "High"


def test_review_workflow(client, seeded):
    response = client.patch(
        f"/api/findings/{seeded[1]}/review",
        json={"human_status": "confirmed", "human_notes": "Reproduced manually."},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["human_status"] == "confirmed"
    assert payload["reviewed_at"]
    assert client.get("/api/findings", params={"verification": "confirmed"}).json()["filtered_total"] == 1

    invalid = client.patch(f"/api/findings/{seeded[1]}/review", json={"human_status": "definitely"})
    assert invalid.status_code == 422


def test_html_report_renders_and_escapes_findings(client, seeded):
    response = client.get(f"/api/scans/{seeded[0]}/report/html")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    assert "Web Application Security Assessment Report" in body
    assert "OWASP Juice Shop" in body
    assert "not a security certification" in body or "proof that the application is secure" in body
    assert "<script>alert('xss')</script>" not in body
    assert "&lt;script&gt;" in body
    assert "PY-INF-001" in body


def test_html_report_download_header(client, seeded):
    response = client.get(f"/api/scans/{seeded[0]}/report/html", params={"download": True})
    assert "attachment" in response.headers["content-disposition"]
    assert "no-store" in response.headers["cache-control"]


def test_pdf_report_generated(client, seeded):
    response = client.get(f"/api/scans/{seeded[0]}/report/pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert len(response.content) > 3000


def test_reports_404_for_unknown_scan(client):
    assert client.get("/api/scans/nope/report/html").status_code == 404
    assert client.get("/api/scans/nope/report/pdf").status_code == 404


def test_bulk_analysis_rejects_bad_limit(client, seeded):
    response = client.post(f"/api/scans/{seeded[0]}/analyze", json={"limit": 0})
    assert response.status_code == 422


def test_empty_scan_report_states_absence_is_not_proof(client, app):
    scan_id, _ = seed_scan(app, status="completed")
    with app.state.db.session() as session:
        scan = session.get(Scan, scan_id)
        scan.summary = {}
        finding = session.query(Finding).filter_by(scan_id=scan_id).one()
        session.delete(finding)
    response = client.get(f"/api/scans/{scan_id}/report/html")
    assert response.status_code == 200
    assert "NOT proof that the application is secure" in response.text
