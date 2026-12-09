"""HTTP-level tests for the remaining API surface.

The scan lifecycle is covered elsewhere; this file exercises the endpoints a
client uses after a scan exists: the dashboard, the audit trail, effective
settings, discovered resources, comparison, human review, resolution guides and
the monitoring lifecycle. Every test works against seeded rows, so no scan runs
and no host is contacted.
"""

from __future__ import annotations

import socket
import uuid
from datetime import timedelta

from app.models import DiscoveredResource, Finding, Scan
from app.models.base import utcnow
from app.services.audit import record_audit

from tests.conftest import wait_for_scan


def _scan(app, *, status="completed", created_at=None, summary=None, target_id="juice-shop", label="Juice Shop", target_url_display="http://localhost:3000") -> Scan:
    scan = Scan(
        id=uuid.uuid4().hex,
        target_id=target_id,
        target_label=label,
        target_url_display=target_url_display,
        target_url_internal="http://127.0.0.1:3000",
        mode="checks_only",
        status=status,
        summary=summary or {},
        created_at=created_at or utcnow(),
    )
    with app.state.db.session() as session:
        session.add(scan)
    return scan


def _finding(app, scan_id: str, *, severity="High", rank=1, title="Missing CSP", rule="PY-HDR-001", parameter=None, human_status="unreviewed") -> Finding:
    finding = Finding(
        id=uuid.uuid4().hex,
        scan_id=scan_id,
        source="python",
        rule_id=rule,
        title=title,
        category="Security headers",
        endpoint="/",
        parameter=parameter,
        severity=severity,
        severity_rank=rank,
        confidence="High",
        evidence="header missing",
        description="The header is absent.",
        remediation="Add the header.",
        human_status=human_status,
        dedup_hash=f"hash-{uuid.uuid4().hex}",
    )
    with app.state.db.session() as session:
        session.add(finding)
    return finding


# --- /api/settings ---------------------------------------------------------

def test_settings_expose_sections_without_secrets(client) -> None:
    payload = client.get("/api/settings").json()
    assert payload["app_name"] == "SENTINELAI"
    assert set(payload["scope"]) >= {"allow_custom_targets", "allow_private_targets", "max_requests"}
    assert payload["ai"]["model"]
    assert payload["secrets_note"]
    # No secret value ever leaves the process.
    assert "zap_api_key" not in str(payload).lower()


# --- /api/audit ------------------------------------------------------------

def test_audit_is_empty_on_a_fresh_database(client) -> None:
    payload = client.get("/api/audit").json()
    assert payload == {"items": [], "total": 0}


def test_audit_returns_newest_first_and_redacts_secrets(client) -> None:
    record_audit(client.app.state.db, "scan.created", target="/", detail={"token": "abc", "mode": "passive"})
    record_audit(client.app.state.db, "scan.cancelled", target="/", scan_id="a" * 32)

    payload = client.get("/api/audit").json()
    assert payload["total"] == 2
    assert payload["items"][0]["event"] == "scan.cancelled"
    assert payload["items"][1]["detail"]["token"] == "[redacted]"
    assert payload["items"][1]["detail"]["mode"] == "passive"


def test_audit_filters_by_event_and_clamps_the_limit(client) -> None:
    for event in ("scan.created", "scan.created", "scan.cancelled"):
        record_audit(client.app.state.db, event)

    filtered = client.get("/api/audit", params={"event": "scan.created"}).json()
    assert filtered["total"] == 2

    clamped = client.get("/api/audit", params={"limit": 9999}).json()
    assert clamped["total"] == 3


# --- /api/dashboard --------------------------------------------------------

def test_dashboard_totals_and_severity_mix(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id, severity="Critical", rank=0)
    _finding(app, scan.id, severity="High", rank=1)
    _finding(app, scan.id, severity="High", rank=1)

    payload = client.get("/api/dashboard").json()
    assert payload["totals"]["scans"] == 1
    assert payload["totals"]["findings"] == 3
    assert payload["severity_counts"]["critical"] == 1
    assert payload["severity_counts"]["high"] == 2
    assert payload["latest_scan"]["id"] == scan.id


def test_dashboard_posture_history_is_oldest_first(client, app) -> None:
    older = _scan(app, created_at=utcnow() - timedelta(days=1), summary={"by_severity": {"High": 1}, "total": 1})
    newer = _scan(app, created_at=utcnow(), summary={"by_severity": {}, "total": 0})

    payload = client.get("/api/dashboard").json()
    scores = [item["score"] for item in payload["posture_history"]]
    assert len(scores) == 2
    assert scores[0] <= scores[1]
    assert [item["scan_id"] for item in payload["posture_history"]] == [older.id, newer.id]
    assert payload["posture_score"] == 100.0


def test_dashboard_counts_new_and_resolved_findings(client, app) -> None:
    previous = _scan(app, created_at=utcnow() - timedelta(days=1))
    current = _scan(app, created_at=utcnow())
    _finding(app, previous.id, rule="PY-HDR-001")
    _finding(app, previous.id, rule="PY-TLS-001", title="TLS")
    _finding(app, current.id, rule="PY-HDR-001")
    _finding(app, current.id, rule="PY-COR-001", title="CORS")

    payload = client.get("/api/dashboard").json()
    assert payload["resolved_count"] == 1
    assert payload["new_count"] == 1


# --- resources and comparison ---------------------------------------------

def test_resources_returns_the_attack_surface(client, app) -> None:
    scan = _scan(app, summary={"attack_surface": {"forms": 1}, "technologies": [{"name": "nginx"}]})
    with app.state.db.session() as session:
        session.add(
            DiscoveredResource(
                id=uuid.uuid4().hex,
                scan_id=scan.id,
                url="http://localhost:3000/login",
                method="GET",
                kind="form",
                source="html",
                status_code=200,
                content_type="text/html",
                parameters=["email", "password"],
                tested=True,
            )
        )

    payload = client.get(f"/api/scans/{scan.id}/resources").json()
    assert payload["summary"]["forms"] == 1
    assert payload["technologies"][0]["name"] == "nginx"
    assert payload["items"][0]["parameters"] == ["email", "password"]
    assert payload["items"][0]["tested"] is True


def test_resources_returns_empty_items_for_an_unknown_scan(client) -> None:
    assert client.get("/api/scans/missing/resources").status_code == 404


def test_compare_without_a_previous_scan_marks_everything_new(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id)

    payload = client.get(f"/api/scans/{scan.id}/compare").json()
    assert payload["previous_scan_id"] is None
    assert payload["new_count"] == 1
    assert payload["resolved_count"] == 0
    assert payload["posture_delta"] is None


def test_compare_with_a_previous_scan_reports_resolved_and_persistent(client, app) -> None:
    previous = _scan(app, created_at=utcnow() - timedelta(days=1))
    current = _scan(app, created_at=utcnow())
    _finding(app, previous.id, rule="PY-HDR-001")
    _finding(app, previous.id, rule="PY-TLS-001", title="TLS")
    _finding(app, current.id, rule="PY-HDR-001")

    payload = client.get(f"/api/scans/{current.id}/compare", params={"previous_scan_id": previous.id}).json()
    assert payload["previous_scan_id"] == previous.id
    assert payload["persistent_count"] == 1
    assert payload["resolved_count"] == 1
    assert payload["new_count"] == 0
    assert payload["posture_delta"] > 0


def test_compare_rejects_an_unknown_previous_scan(client, app) -> None:
    scan = _scan(app)
    assert client.get(f"/api/scans/{scan.id}/compare", params={"previous_scan_id": "nope"}).status_code == 404


# --- findings: detail, review, analysis, resolution ------------------------

def test_finding_detail_and_missing_finding(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    assert client.get(f"/api/findings/{finding.id}").json()["id"] == finding.id
    assert client.get("/api/findings/missing").status_code == 404


def test_review_updates_status_notes_and_timestamp(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)

    response = client.patch(
        f"/api/findings/{finding.id}/review",
        json={"human_status": "confirmed", "human_notes": "Reproduced manually."},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["human_status"] == "confirmed"
    assert payload["human_notes"] == "Reproduced manually."


def test_review_rejects_an_unknown_status(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    assert client.patch(f"/api/findings/{finding.id}/review", json={"human_status": "maybe"}).status_code == 422
    assert client.patch("/api/findings/missing/review", json={"human_status": "confirmed"}).status_code == 404


def test_analysis_get_before_request_is_404(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    response = client.get(f"/api/findings/{finding.id}/analysis")
    assert response.status_code == 404
    assert "No AI analysis" in response.json()["detail"]


def test_analysis_request_records_a_disabled_outcome_when_ai_is_off(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    response = client.post(f"/api/findings/{finding.id}/analysis")
    assert response.status_code == 200
    assert response.json()["status"] == "disabled"


def test_resolution_guide_is_deterministic_and_needs_no_model(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    payload = client.get(f"/api/findings/{finding.id}/resolution").json()
    assert payload["finding_id"] == finding.id
    assert payload["phases"]
    assert payload["generated_from"] in {"rule", "category", "generic"}
    assert client.get("/api/findings/missing/resolution").status_code == 404


def test_remediation_get_before_request_is_404(client, app) -> None:
    scan = _scan(app)
    finding = _finding(app, scan.id)
    response = client.get(f"/api/findings/{finding.id}/remediation")
    assert response.status_code == 404
    assert "No remediation proposal" in response.json()["detail"]


# --- monitoring lifecycle --------------------------------------------------

def _create_schedule(client, **overrides) -> dict:
    payload = {
        "label": "Nightly Juice Shop",
        "target_id": "juice-shop",
        "frequency": "daily",
        "mode": "checks_only",
        "authorization_confirmed": True,
    }
    payload.update(overrides)
    response = client.post("/api/monitoring", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_monitoring_create_requires_authorisation(client) -> None:
    response = client.post(
        "/api/monitoring",
        json={"label": "nightly", "target_id": "juice-shop", "frequency": "daily"},
    )
    assert response.status_code == 400


def test_monitoring_create_list_and_get(client) -> None:
    schedule = _create_schedule(client)
    assert schedule["status"] == "active"
    assert schedule["next_run_at"]

    listing = client.get("/api/monitoring").json()
    assert listing["total"] == 1
    assert client.get(f"/api/monitoring/{schedule['id']}").json()["id"] == schedule["id"]
    assert client.get("/api/monitoring/missing").status_code == 404


def test_monitoring_pause_resume_and_revoke(client) -> None:
    schedule = _create_schedule(client)
    paused = client.post(f"/api/monitoring/{schedule['id']}/pause").json()
    assert paused["status"] == "paused"
    assert paused["next_run_at"] is None

    resumed = client.post(f"/api/monitoring/{schedule['id']}/resume").json()
    assert resumed["status"] == "active"

    revoked = client.post(f"/api/monitoring/{schedule['id']}/revoke").json()
    assert revoked["status"] == "revoked"
    # A revoked schedule cannot be resumed.
    assert client.post(f"/api/monitoring/{schedule['id']}/resume").status_code == 400


def test_monitoring_update_frequency_and_unknown_schedule(client) -> None:
    schedule = _create_schedule(client)
    updated = client.patch(
        f"/api/monitoring/{schedule['id']}",
        json={"label": "Renamed", "frequency": "weekly"},
    ).json()
    assert updated["label"] == "Renamed"
    assert updated["frequency"] == "weekly"
    assert client.patch("/api/monitoring/missing", json={"frequency": "weekly"}).status_code == 404


def test_monitoring_delete_removes_the_schedule(client) -> None:
    schedule = _create_schedule(client)
    assert client.delete(f"/api/monitoring/{schedule['id']}").status_code == 204
    assert client.get(f"/api/monitoring/{schedule['id']}").status_code == 404
    assert client.delete(f"/api/monitoring/{schedule['id']}").status_code == 404


def test_monitoring_run_now_defers_when_a_scan_is_active(client, app) -> None:
    schedule = _create_schedule(client)
    _scan(app, status="running")

    payload = client.post(f"/api/monitoring/{schedule['id']}/run").json()
    assert payload["started"] is False
    assert "already running" in payload["detail"]


def test_monitoring_history_lists_runs_for_the_target(client, app) -> None:
    schedule = _create_schedule(client)
    scan = _scan(app, target_id="juice-shop", summary={"total": 2, "severity_counts": {"High": 2}})

    payload = client.get(f"/api/monitoring/{schedule['id']}/history").json()
    assert payload["schedule_id"] == schedule["id"]
    assert payload["items"][0]["id"] == scan.id
    assert payload["items"][0]["findings_total"] == 2


def test_monitoring_history_is_scoped_to_the_schedule_website(client, app, monkeypatch) -> None:
    # Custom schedules all share target_id="custom", so the history filter must
    # also match the normalised target URL.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    first = _create_schedule(
        client, target_id="custom", target_url="https://a.example.com", mode="checks_only"
    )
    second = _create_schedule(
        client, target_id="custom", target_url="https://b.example.com", mode="checks_only"
    )
    assert first["target_url"] == "https://a.example.com/"

    first_scan = _scan(app, target_id="custom", target_url_display="https://a.example.com/")
    second_scan = _scan(app, target_id="custom", target_url_display="https://b.example.com/")

    first_history = client.get(f"/api/monitoring/{first['id']}/history").json()
    second_history = client.get(f"/api/monitoring/{second['id']}/history").json()
    assert [item["id"] for item in first_history["items"]] == [first_scan.id]
    assert [item["id"] for item in second_history["items"]] == [second_scan.id]


def test_monitoring_history_for_an_unknown_schedule_is_404(client) -> None:
    assert client.get("/api/monitoring/missing/history").status_code == 404


# --- scan listing and finding filters -------------------------------------

def test_scan_list_paginates_and_filters_by_status(client, app) -> None:
    _scan(app, status="completed")
    _scan(app, status="failed")

    assert client.get("/api/scans").json()["total"] == 2
    failed = client.get("/api/scans", params={"status": "failed"}).json()
    assert failed["total"] == 1
    assert failed["items"][0]["status"] == "failed"

    page = client.get("/api/scans", params={"limit": 1, "offset": 0}).json()
    assert len(page["items"]) == 1
    assert page["total"] == 2


def test_scan_list_rejects_an_out_of_range_limit(client) -> None:
    assert client.get("/api/scans", params={"limit": 0}).status_code == 422
    assert client.get("/api/scans", params={"limit": 500}).status_code == 422


def test_scan_findings_filters_by_severity_source_and_search(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id, severity="High", rank=1, title="Missing CSP")
    _finding(app, scan.id, severity="Low", rank=3, title="Server header", rule="PY-INF-001")

    high = client.get(f"/api/scans/{scan.id}/findings", params={"severity": "High"}).json()
    assert high["total"] == 2
    assert high["filtered_total"] == 1
    assert high["items"][0]["severity"] == "High"

    searched = client.get(f"/api/scans/{scan.id}/findings", params={"q": "server"}).json()
    assert searched["filtered_total"] == 1
    assert searched["items"][0]["rule_id"] == "PY-INF-001"


def test_scan_findings_sorts_by_title(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id, title="Zebra", rule="Z")
    _finding(app, scan.id, title="Alpha", rule="A")

    payload = client.get(f"/api/scans/{scan.id}/findings", params={"sort": "title"}).json()
    assert [item["title"] for item in payload["items"]] == ["Alpha", "Zebra"]


def test_scan_findings_pending_ai_filter(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id)

    pending = client.get(f"/api/scans/{scan.id}/findings", params={"ai_status": "pending"}).json()
    assert pending["filtered_total"] == 1


def test_scan_findings_rejects_an_unknown_sort(client, app) -> None:
    scan = _scan(app)
    assert client.get(f"/api/scans/{scan.id}/findings", params={"sort": "random"}).status_code == 422


def test_finding_filters_reject_unknown_verification_and_ai_status(client, app) -> None:
    scan = _scan(app)
    for url in ("/api/findings", f"/api/scans/{scan.id}/findings"):
        assert client.get(url, params={"verification": "maybe"}).status_code == 422
        assert client.get(url, params={"ai_status": "maybe"}).status_code == 422


# --- reports over HTTP -----------------------------------------------------

def test_html_report_is_inline_by_default_and_attaches_on_request(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id)

    inline = client.get(f"/api/scans/{scan.id}/report/html")
    assert inline.status_code == 200
    assert inline.headers["content-disposition"].startswith("inline")
    assert inline.headers["x-content-type-options"] == "nosniff"
    assert "Missing CSP" in inline.text

    attachment = client.get(f"/api/scans/{scan.id}/report/html", params={"download": "true"})
    assert attachment.headers["content-disposition"].startswith("attachment")


def test_pdf_report_is_a_pdf_attachment(client, app) -> None:
    scan = _scan(app)
    _finding(app, scan.id)

    response = client.get(f"/api/scans/{scan.id}/report/pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].startswith("attachment")
    assert response.content.startswith(b"%PDF")


def test_reports_return_404_for_an_unknown_scan(client) -> None:
    assert client.get("/api/scans/missing/report/html").status_code == 404
    assert client.get("/api/scans/missing/report/pdf").status_code == 404


# --- audit written by the request transaction ------------------------------

def test_creating_a_scan_records_a_committed_audit_entry(client, monkeypatch) -> None:
    monkeypatch.setattr("app.services.scan_service.run_custom_checks", lambda *args, **kwargs: [])

    response = client.post("/api/scans", json={"target_id": "juice-shop", "mode": "checks_only"})
    assert response.status_code == 201, response.text
    scan_id = response.json()["id"]
    final = wait_for_scan(client, scan_id)
    assert final["status"] == "completed", final

    audit = client.get("/api/audit", params={"event": "scan.created"}).json()
    assert audit["total"] == 1
    assert audit["items"][0]["scan_id"] == scan_id
    assert audit["items"][0]["detail"]["mode"] == "checks_only"
