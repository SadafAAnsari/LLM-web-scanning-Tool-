"""Tests for the availability probes.

The probes run on the dashboard, so they must be fast, must never raise, and
must explain *why* a service is unavailable.
"""

from __future__ import annotations

import requests

from app.ai.llm_client import ProviderStatus
from app.services import availability


class FakeResponse:
    def __init__(self, status_code: int = 200, payload=None, invalid_json: bool = False) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {"version": "2.15.0"}
        self._invalid_json = invalid_json

    def json(self):
        if self._invalid_json:
            raise ValueError("not json")
        return self._payload


def _patch_get(monkeypatch, behaviour):
    def fake_get(url, params=None, timeout=None):
        return behaviour(url, params, timeout)

    monkeypatch.setattr(availability.requests, "get", fake_get)


def test_zap_is_unavailable_without_an_api_key(settings) -> None:
    settings = settings.model_copy(update={"zap_api_key": ""})
    status = availability.check_zap(settings)
    assert status.available is False
    assert "not configured" in status.detail


def test_zap_reports_a_connection_error(monkeypatch, settings) -> None:
    def boom(url, params, timeout):
        raise requests.ConnectionError("refused")

    _patch_get(monkeypatch, boom)
    status = availability.check_zap(settings)
    assert status.available is False
    assert "ConnectionError" in status.detail
    assert status.url == settings.zap_base_url


def test_zap_reports_a_non_200_response(monkeypatch, settings) -> None:
    _patch_get(monkeypatch, lambda url, params, timeout: FakeResponse(status_code=500))
    status = availability.check_zap(settings)
    assert status.available is False
    assert "HTTP 500" in status.detail


def test_zap_is_available_and_reports_its_version(monkeypatch, settings) -> None:
    _patch_get(monkeypatch, lambda url, params, timeout: FakeResponse(payload={"version": "2.15.0"}))
    status = availability.check_zap(settings)
    assert status.available is True
    assert "2.15.0" in status.detail


def test_zap_tolerates_an_invalid_json_body(monkeypatch, settings) -> None:
    _patch_get(monkeypatch, lambda url, params, timeout: FakeResponse(invalid_json=True))
    status = availability.check_zap(settings)
    assert status.available is True
    assert "unknown" in status.detail


def test_zap_sends_the_api_key_and_a_short_timeout(monkeypatch, settings) -> None:
    seen: dict = {}

    def capture(url, params, timeout):
        seen.update(url=url, params=params, timeout=timeout)
        return FakeResponse()

    _patch_get(monkeypatch, capture)
    availability.check_zap(settings)
    assert seen["params"] == {"apikey": settings.zap_api_key}
    assert seen["timeout"] is not None and seen["timeout"] <= 2.0


class FakeAnalysisService:
    def __init__(self, available: bool, model_present: bool, detail: str = "probe") -> None:
        self._status = ProviderStatus(
            available=available,
            model_present=model_present,
            detail=detail,
            models=[],
        )

    def availability(self) -> ProviderStatus:
        return self._status


def test_ai_is_available_only_when_the_model_is_present(settings) -> None:
    service = FakeAnalysisService(available=True, model_present=True, detail="ready")
    status = availability.check_ai(service, settings)
    assert status.available is True
    assert status.model == settings.ollama_model


def test_ai_is_unavailable_when_the_model_is_missing(settings) -> None:
    service = FakeAnalysisService(available=True, model_present=False, detail="pull the model")
    status = availability.check_ai(service, settings)
    assert status.available is False
    assert status.detail == "pull the model"
