"""Tests for the OWASP ZAP API client.

The client is the only component that talks to ZAP, so its error handling and
its alert pagination are worth pinning without a running container. No test
opens a socket: every call goes through a fake session.
"""

from __future__ import annotations

import pytest
import requests

from app.scanner.zap_engine import (
    MAX_ALERTS,
    ScanCancelled,
    ZapClient,
    ZapError,
    ZapUnavailableError,
)


class FakeResponse:
    def __init__(self, status_code: int = 200, payload=None, invalid_json: bool = False) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {"ok": True}
        self._invalid_json = invalid_json

    def json(self):
        if self._invalid_json:
            raise ValueError("not json")
        return self._payload


class FakeSession:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.headers: dict[str, str] = {}
        self.calls: list[tuple[str, dict, float | None]] = []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, dict(params or {}), timeout))
        return self.handler(url, params)


def _client(settings, handler) -> tuple[ZapClient, FakeSession]:
    session = FakeSession(handler)
    return ZapClient(settings, http=session), session


# --- _request --------------------------------------------------------------


def test_a_missing_api_key_disables_the_client(settings) -> None:
    settings = settings.model_copy(update={"zap_api_key": ""})
    client, session = _client(settings, lambda url, params: FakeResponse())
    with pytest.raises(ZapUnavailableError):
        client.version()
    assert session.calls == []


def test_the_api_key_and_timeout_are_sent(settings) -> None:
    client, session = _client(settings, lambda url, params: FakeResponse(payload={"version": "2.15.0"}))
    client.version()
    url, params, timeout = session.calls[0]
    assert url.endswith("/JSON/core/view/version/")
    assert params["apikey"] == settings.zap_api_key
    assert timeout == settings.zap_timeout_seconds


def test_a_connection_error_is_wrapped(settings) -> None:
    def boom(url, params):
        raise requests.ConnectionError("refused")

    client, _ = _client(settings, boom)
    with pytest.raises(ZapUnavailableError) as error:
        client.version()
    assert "not reachable" in str(error.value)


def test_a_non_200_response_is_an_error(settings) -> None:
    client, _ = _client(settings, lambda url, params: FakeResponse(status_code=500))
    with pytest.raises(ZapError) as error:
        client.version()
    assert "HTTP 500" in str(error.value)


def test_non_json_output_is_an_error(settings) -> None:
    client, _ = _client(settings, lambda url, params: FakeResponse(invalid_json=True))
    with pytest.raises(ZapError) as error:
        client.version()
    assert "non-JSON" in str(error.value)


def test_an_api_error_payload_is_an_error(settings) -> None:
    payload = {"code": "bad", "message": "invalid api key"}
    client, _ = _client(settings, lambda url, params: FakeResponse(payload=payload))
    with pytest.raises(ZapError) as error:
        client.version()
    assert "invalid api key" in str(error.value)


# --- health ----------------------------------------------------------------


def test_health_reports_a_reachable_version(settings) -> None:
    client, _ = _client(settings, lambda url, params: FakeResponse(payload={"version": "2.15.0"}))
    available, detail = client.health()
    assert available is True
    assert "2.15.0" in detail


def test_health_reports_an_unreachable_zap(settings) -> None:
    def boom(url, params):
        raise requests.ConnectionError("refused")

    client, _ = _client(settings, boom)
    available, detail = client.health()
    assert available is False
    assert detail


# --- alert collection ------------------------------------------------------


def _alerts_handler(batches: list[list[dict]]):
    def handler(url, params):
        if "view/alerts" not in url:
            return FakeResponse()
        start = int((params or {}).get("start", 0))
        count = int((params or {}).get("count", 100))
        page_index = start // count
        batch = batches[page_index] if page_index < len(batches) else []
        return FakeResponse(payload={"alerts": batch})

    return handler


def test_fetch_alerts_paginates_until_a_short_page(settings) -> None:
    first = [{"alert": str(i)} for i in range(100)]
    second = [{"alert": str(i)} for i in range(20)]
    client, session = _client(settings, _alerts_handler([first, second]))
    alerts = client._fetch_alerts("http://localhost:3000")
    assert len(alerts) == 120
    assert len(session.calls) == 2


def test_fetch_alerts_stops_at_the_maximum(settings) -> None:
    full_page = [{"alert": "x"} for _ in range(100)]
    client, session = _client(settings, _alerts_handler([full_page] * 10))
    alerts = client._fetch_alerts("http://localhost:3000")
    assert len(alerts) == MAX_ALERTS
    assert len(session.calls) == MAX_ALERTS // 100


def test_fetch_alerts_stops_on_an_empty_page(settings) -> None:
    client, session = _client(settings, _alerts_handler([[]]))
    assert client._fetch_alerts("http://localhost:3000") == []
    assert len(session.calls) == 1


def test_count_spider_urls_returns_the_result_length(settings) -> None:
    payload = {"results": ["http://localhost:3000/", "http://localhost:3000/login"]}
    client, _ = _client(settings, lambda url, params: FakeResponse(payload=payload))
    assert client._count_spider_urls() == 2


def test_count_spider_urls_tolerates_an_api_error(settings) -> None:
    payload = {"code": "bad", "message": "no"}
    client, _ = _client(settings, lambda url, params: FakeResponse(payload=payload))
    assert client._count_spider_urls() == 0


# --- cancellation and shutdown --------------------------------------------


def test_stop_all_scans_swallows_zap_errors(settings) -> None:
    client, _ = _client(settings, lambda url, params: FakeResponse(status_code=500))
    client.stop_all_scans()  # must not raise


def test_a_cancelled_scan_raises_before_crawling(settings) -> None:
    settings = settings.model_copy(update={"zap_passive_wait_seconds": 0})
    client, _ = _client(settings, lambda url, params: FakeResponse(payload={"scan": "1", "status": "0"}))
    with pytest.raises(ScanCancelled):
        client.run_passive_scan("http://localhost:3000", cancel_check=lambda: True)
