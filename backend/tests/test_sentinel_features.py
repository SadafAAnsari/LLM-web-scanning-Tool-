from __future__ import annotations

import json
import uuid
from datetime import timedelta
from types import SimpleNamespace

from app.ai.analyzer import AnalysisService
from app.ai.retrieval import KnowledgeBase
from app.config import PROJECT_ROOT
from app.constants import ScanStatus
from app.main import create_app
from app.models import AuditLog, Finding, Scan
from app.models.base import utcnow
from app.scanner.scope_guard import ApprovedTarget
from app.services.monitoring import MonitoringService, build_comparison
from app.services.resolution_guides import build_resolution_guide
from fastapi.testclient import TestClient

from tests.conftest import make_settings

VALID_REMEDIATION = {
    "language": "python",
    "explanation": "The response omits a Content-Security-Policy header, removing a defence-in-depth control.",
    "root_cause": "The application does not set a CSP header for HTML responses.",
    "risk": "If an injection flaw exists, the missing policy makes script execution easier.",
    "remediation_steps": ["Define a restrictive CSP.", "Roll it out in report-only mode first."],
    "secure_coding": ["Use framework middleware to set the header centrally."],
    "before_code": "response.headers['X-Frame-Options'] = 'DENY'",
    "after_code": "response.headers['Content-Security-Policy'] = \"default-src 'self'\"",
    "testing_steps": ["Load the application and inspect response headers."],
    "verification_steps": ["Re-run the passive check and confirm the header is present."],
    "limitations": ["This advice cannot confirm the full application behaviour."],
    "references": [
        {
            "title": "Content Security Policy Cheat Sheet",
            "url": "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        },
        {"title": "Made up", "url": "https://evil.example.com/not-allowed"},
    ],
}


class RemediationProvider:
    name = "ollama"
    model = "test-model"

    def __init__(self, payload: dict | None = None, available: bool = True) -> None:
        self.payload = json.dumps(payload or VALID_REMEDIATION)
        self.available = available
        self.calls: list[tuple[str, str]] = []

    def status(self):
        from app.ai.llm_client import ProviderStatus

        return ProviderStatus(
            available=self.available,
            model_present=self.available,
            detail="fake provider",
            models=[self.model] if self.available else [],
        )

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        return self.payload


def make_service(tmp_path, provider):
    settings = make_settings(tmp_path, ai_enabled=True)
    kb = KnowledgeBase(PROJECT_ROOT / "knowledge_base" / "security_guidance.json")
    return AnalysisService(settings, kb, provider=provider)


FINDING = {
    "rule_id": "PY-HDR-001",
    "title": "Content-Security-Policy header is missing",
    "category": "Security headers",
    "endpoint": "/",
    "method": "GET",
    "parameter": None,
    "severity": "Medium",
    "confidence": "High",
    "cwe_id": "693",
    "wasc_id": None,
    "evidence": "GET / -> HTTP 200\nNo Content-Security-Policy header",
    "description": "The response does not define a CSP.",
    "remediation": "Add a CSP.",
    "source": "python",
}


def test_remediation_returns_validated_structured_advice(tmp_path):
    provider = RemediationProvider()
    service = make_service(tmp_path, provider)

    outcome = service.recommend_remediation(FINDING, language="python", code_snippet="<html></html>")

    assert outcome.status == "completed"
    assert outcome.data is not None
    assert outcome.data.language == "python"
    assert outcome.data.remediation_steps
    # Only approved security-guidance references survive.
    assert [ref.url for ref in outcome.data.references] == [VALID_REMEDIATION["references"][0]["url"]]
    assert any("removed" in item for item in outcome.data.limitations)


def test_remediation_marks_unavailable_without_faking_advice(tmp_path):
    service = make_service(tmp_path, RemediationProvider(available=False))
    outcome = service.recommend_remediation(FINDING)
    assert outcome.status == "unavailable"
    assert outcome.data is None
    assert outcome.error


def test_remediation_never_persists_or_echoes_the_source_snippet(tmp_path):
    provider = RemediationProvider()
    settings = make_settings(tmp_path, ai_enabled=True)
    app = create_app(settings=settings, provider=provider)
    finding_id = uuid.uuid4().hex
    scan_id = uuid.uuid4().hex

    with TestClient(app) as client:
        with app.state.db.session() as session:
            session.add(
                Scan(
                    id=scan_id,
                    target_id="juice-shop",
                    target_label="Juice Shop",
                    target_url_display="http://localhost:3000",
                    target_url_internal="http://juice-shop:3000",
                    mode="checks_only",
                    status=ScanStatus.COMPLETED,
                    summary={},
                )
            )
            session.add(
                Finding(
                    id=finding_id,
                    scan_id=scan_id,
                    source="python",
                    rule_id="PY-HDR-001",
                    title="Missing CSP",
                    category="Security headers",
                    endpoint="/",
                    severity="Medium",
                    severity_rank=2,
                    evidence="header missing",
                    description="d",
                    remediation="r",
                    dedup_hash="hash-remediation",
                )
            )

        secret_snippet = "DB_PASSWORD=SUPERSECRETVALUE\nprint('hello')"
        response = client.post(
            f"/api/findings/{finding_id}/remediation",
            json={"language": "python", "code_snippet": secret_snippet, "context": "internal app"},
        )
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["status"] == "completed"
        assert "SUPERSECRETVALUE" not in json.dumps(payload)
        assert payload["disclaimer"].startswith("AI-generated proposal only")

        # The snippet reached the model but was not stored.
        assert secret_snippet in provider.calls[0][1]
        with app.state.db.session() as session:
            from app.models import RemediationAdvice

            row = session.execute(
                __import__("sqlalchemy").select(RemediationAdvice)
            ).scalar_one()
            assert "SUPERSECRETVALUE" not in json.dumps(
                {
                    "explanation": row.explanation,
                    "root_cause": row.root_cause,
                    "risk": row.risk,
                    "steps": row.remediation_steps,
                    "before": row.before_code,
                    "after": row.after_code,
                }
            )

        # The audit entry is committed with the request, not dropped behind a
        # second connection that would wait on the request's write lock.
        with app.state.db.session() as session:
            audit = session.query(AuditLog).filter_by(event="remediation.generated").one()
            assert audit.detail["finding_id"] == finding_id
            assert audit.detail["status"] == "completed"


def test_remediation_requires_a_finding(tmp_path):
    app = create_app(settings=make_settings(tmp_path, ai_enabled=True), provider=RemediationProvider())
    with TestClient(app) as client:
        response = client.post("/api/findings/does-not-exist/remediation", json={})
        assert response.status_code == 404


class FakeScanService:
    def __init__(self) -> None:
        self.created: list[dict] = []

    def target_for(self, target_id: str) -> ApprovedTarget:
        return ApprovedTarget(
            id=target_id,
            label="Juice Shop",
            description="lab",
            docker_url="http://juice-shop:3000",
            native_url="http://127.0.0.1:3000",
            display_url="http://localhost:3000",
            allowed_hosts=("juice-shop",),
            allowed_port=3000,
        )

    def create_scan(self, target_id, mode, **kwargs):
        self.created.append({"target_id": target_id, "mode": mode, **kwargs})
        return SimpleNamespace(id=f"scan-{len(self.created)}", status="queued")


def test_monitoring_lifecycle_and_scheduler(app):
    fake = FakeScanService()
    service = MonitoringService(app.state.settings, app.state.db, fake)

    from app.schemas.monitoring import MonitorCreate

    schedule = service.create(
        MonitorCreate(
            label="Weekly lab check",
            target_id="juice-shop",
            mode="checks_only",
            frequency="weekly",
            authorization_confirmed=True,
        )
    )
    assert schedule.status == "active"
    assert schedule.next_run_at is not None
    assert schedule.authorization_confirmed is True

    paused = service.set_status(schedule.id, "paused")
    assert paused.status == "paused"
    assert paused.next_run_at is None
    resumed = service.set_status(schedule.id, "active")
    assert resumed.status == "active"

    scan = service.run_now(schedule.id)
    assert scan is not None and scan.id == "scan-1"
    assert fake.created[0]["authorization_confirmed"] is True

    revoked = service.set_status(schedule.id, "revoked")
    assert revoked.status == "revoked"
    try:
        service.set_status(schedule.id, "active")
    except ValueError as exc:
        assert "revoked" in str(exc).lower()
    else:  # pragma: no cover
        raise AssertionError("revoked schedules must not be resumable")


def test_monitoring_requires_authorisation(app):
    service = MonitoringService(app.state.settings, app.state.db, FakeScanService())
    from app.schemas.monitoring import MonitorCreate

    try:
        service.create(
            MonitorCreate(
                label="No consent",
                target_id="juice-shop",
                mode="checks_only",
                frequency="daily",
                authorization_confirmed=False,
            )
        )
    except Exception as exc:
        assert "authorisation" in str(exc).lower()
    else:  # pragma: no cover
        raise AssertionError("monitoring without authorisation must be rejected")


def test_due_schedule_starts_a_scan_and_advances(app):
    fake = FakeScanService()
    service = MonitoringService(app.state.settings, app.state.db, fake)
    from app.schemas.monitoring import MonitorCreate

    schedule = service.create(
        MonitorCreate(
            label="Daily",
            target_id="juice-shop",
            mode="checks_only",
            frequency="daily",
            authorization_confirmed=True,
        )
    )
    with app.state.db.session() as session:
        row = session.get(type(schedule), schedule.id)
        row.next_run_at = utcnow() - timedelta(minutes=1)

    started = service.run_due()
    assert started == ["scan-1"]
    refreshed = service.get(schedule.id)
    assert refreshed.last_scan_id == "scan-1"
    assert refreshed.next_run_at > utcnow()


def test_comparison_uses_stable_identity_not_evidence(app):
    def finding(rule, endpoint, severity, evidence):
        return SimpleNamespace(
            source="python",
            rule_id=rule,
            endpoint=endpoint,
            parameter=None,
            severity=severity,
            title=rule,
            evidence=evidence,
        )

    current = [
        finding("A", "/", "High", "new evidence text"),
        finding("B", "/login", "Low", "same"),
        finding("C", "/api", "Medium", "changed severity"),
    ]
    previous = [
        finding("A", "/", "High", "old evidence text"),
        finding("C", "/api", "Low", "changed severity"),
        finding("D", "/old", "Medium", "resolved"),
    ]
    scan = SimpleNamespace(id="current", target_url_display="http://lab")
    previous_scan = SimpleNamespace(id="previous", target_url_display="http://lab")

    comparison = build_comparison(None, scan, previous_scan, current, previous)

    assert comparison.new_count == 1
    assert comparison.resolved_count == 1
    assert comparison.persistent_count == 2
    assert comparison.new[0].rule_id == "B"
    assert comparison.resolved[0].rule_id == "D"
    assert [item.rule_id for item in comparison.severity_changes] == ["C"]
    assert comparison.posture_delta is not None


def test_resolution_guide_is_rule_specific_for_python_findings():
    finding = SimpleNamespace(
        id="finding-1",
        rule_id="PY-HDR-001",
        title="Content-Security-Policy header is missing",
        category="Security headers",
        source="python",
        severity="Medium",
        confidence="High",
        evidence="GET / -> HTTP 200\nSECRET-EVIDENCE-VALUE",
        attack="<script>alert(1)</script>",
    )

    guide = build_resolution_guide(finding)

    assert guide.generated_from == "rule"
    assert guide.rule_id == "PY-HDR-001"
    assert guide.effort == "Medium"
    assert len(guide.phases) == 4
    assert guide.quick_hints
    assert guide.acceptance_criteria
    assert all(ref.url.startswith("https://") for ref in guide.references)
    # The deterministic roadmap must not replay evidence or attack text.
    serialized = guide.model_dump_json()
    assert "SECRET-EVIDENCE-VALUE" not in serialized
    assert "<script>" not in serialized
    assert "does not add evidence" in guide.notice


def test_resolution_guide_falls_back_to_zap_category():
    finding = SimpleNamespace(
        id="finding-2",
        rule_id="10202",
        title="Absence of Anti-CSRF Tokens",
        category="Cross-site request forgery",
        source="zap",
        severity="Medium",
        confidence="Medium",
        evidence="no token",
        attack=None,
    )

    guide = build_resolution_guide(finding)

    assert guide.generated_from == "category"
    assert "anti-CSRF" in guide.summary
    assert any("token" in action.lower() for action in guide.verification_steps)


def test_resolution_guide_uses_generic_fallback_for_unknown_category():
    finding = SimpleNamespace(
        id="finding-3",
        rule_id="99999",
        title="Unknown scanner alert",
        category="A category the application has never seen",
        source="zap",
        severity="Low",
        confidence=None,
        evidence="",
        attack=None,
    )

    guide = build_resolution_guide(finding)

    assert guide.generated_from == "generic"
    assert guide.phases
    assert guide.acceptance_criteria


def test_resolution_endpoint_returns_guide_and_404(app):
    scan_id = uuid.uuid4().hex
    finding_id = uuid.uuid4().hex

    with TestClient(app) as client:
        with app.state.db.session() as session:
            session.add(
                Scan(
                    id=scan_id,
                    target_id="juice-shop",
                    target_label="Juice Shop",
                    target_url_display="http://localhost:3000",
                    target_url_internal="http://juice-shop:3000",
                    mode="checks_only",
                    status=ScanStatus.COMPLETED,
                    summary={},
                )
            )
            session.add(
                Finding(
                    id=finding_id,
                    scan_id=scan_id,
                    source="python",
                    rule_id="PY-CKI-001",
                    title="Cookie is missing the HttpOnly flag",
                    category="Cookie configuration",
                    endpoint="/",
                    severity="Medium",
                    severity_rank=2,
                    evidence="Set-Cookie: session=abc",
                    description="d",
                    remediation="r",
                    dedup_hash="hash-resolution",
                )
            )

        response = client.get(f"/api/findings/{finding_id}/resolution")
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["generated_from"] == "rule"
        assert payload["rule_id"] == "PY-CKI-001"
        assert payload["finding_id"] == finding_id
        assert "evidence" not in payload
        assert "attack" not in payload
        assert "session=abc" not in json.dumps(payload)

        missing = client.get("/api/findings/does-not-exist/resolution")
        assert missing.status_code == 404
