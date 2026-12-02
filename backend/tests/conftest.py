"""Shared pytest fixtures.

Every test gets an isolated SQLite database and its own FastAPI app instance.
Network access is always mocked: tests never scan a real host.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.ai.llm_client import ProviderStatus
from app.ai.retrieval import KnowledgeBase
from app.config import PROJECT_ROOT, Settings
from app.main import create_app

JUICE_SHOP_TARGET = PROJECT_ROOT / "config" / "approved_targets.json"
KNOWLEDGE_BASE = PROJECT_ROOT / "knowledge_base" / "security_guidance.json"


def make_settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        data_dir=str(tmp_path / "data"),
        reports_dir=str(tmp_path / "reports"),
        lab_network_mode="native",
        ai_enabled=False,
        ai_triage_async=False,
        zap_api_key="test-zap-key",
        zap_base_url="http://127.0.0.1:19999",
        ollama_base_url="http://127.0.0.1:19998",
        approved_targets_file=str(JUICE_SHOP_TARGET),
        knowledge_base_file=str(KNOWLEDGE_BASE),
        request_timeout_seconds=2.0,
        zap_timeout_seconds=2.0,
        ollama_timeout_seconds=5.0,
    )
    values.update(overrides)
    return Settings(**values)


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture()
def knowledge_base() -> KnowledgeBase:
    return KnowledgeBase(KNOWLEDGE_BASE)


@pytest.fixture()
def app(settings: Settings):
    application = create_app(settings=settings)
    yield application


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def wait_for_scan(client: TestClient, scan_id: str, timeout: float = 15.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200, response.text
        payload = response.json()
        if payload["status"] in {"completed", "failed", "cancelled"}:
            return payload
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout}s")


class FakeProvider:
    """Deterministic stand-in for Ollama."""

    name = "ollama"
    model = "qwen2.5:1.5b-instruct"

    def __init__(self, payload: str | None = None, available: bool = True) -> None:
        self.payload = payload or VALID_AI_JSON
        self.available = available
        self.calls: list[tuple[str, str]] = []

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            available=self.available,
            model_present=self.available,
            detail="fake provider" if self.available else "model service unavailable",
            models=[self.model] if self.available else [],
        )

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        return self.payload


VALID_AI_JSON = """
{
  "summary": "The response omits a Content-Security-Policy header, which removes a defence-in-depth layer.",
  "observed_facts": ["No Content-Security-Policy header was present on GET /."],
  "assessment": "This is a configuration gap. It does not prove that cross-site scripting is exploitable.",
  "evidence_support": "supported",
  "severity_recommendation": "Low",
  "remediation_steps": ["Define a restrictive CSP and roll it out in report-only mode first."],
  "verification_steps": ["Inspect the response headers in browser developer tools."],
  "limitations": ["Only the root document was inspected by this check."],
  "references": [
    {"title": "Content Security Policy Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"},
    {"title": "Invented source", "url": "https://evil.example.com/made-up"}
  ]
}
"""
