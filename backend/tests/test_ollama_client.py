from __future__ import annotations

import pytest
import requests
from app.ai.llm_client import LLMError, LLMUnavailableError, NullProvider, OllamaProvider

from tests.conftest import make_settings


class FakeResponse:
    def __init__(self, status_code: int, payload=None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, get_response=None, post_responses=None) -> None:
        self.get_response = get_response
        self.post_responses = list(post_responses or [])
        self.post_calls = 0
        self.last_json = None

    def get(self, url, timeout=None, params=None):
        if isinstance(self.get_response, Exception):
            raise self.get_response
        return self.get_response

    def post(self, url, json=None, timeout=None):
        self.post_calls += 1
        self.last_json = json
        response = self.post_responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def provider(tmp_path, session, model="qwen2.5:1.5b-instruct"):
    settings = make_settings(tmp_path, ai_enabled=True, ollama_model=model)
    instance = OllamaProvider(settings, session=session)
    instance._sleep = lambda seconds: None
    return instance


def test_status_reports_model_present(tmp_path):
    session = FakeSession(get_response=FakeResponse(200, {"models": [{"name": "qwen2.5:1.5b-instruct"}]}))
    status = provider(tmp_path, session).status()
    assert status.available and status.model_present
    assert "installed" in status.detail


def test_status_reports_missing_model(tmp_path):
    session = FakeSession(get_response=FakeResponse(200, {"models": [{"name": "llama3.2:3b"}]}))
    status = provider(tmp_path, session).status()
    assert status.available
    assert not status.model_present
    assert "ollama pull" in status.detail


def test_status_reports_unreachable_service(tmp_path):
    session = FakeSession(get_response=requests.ConnectionError("refused"))
    status = provider(tmp_path, session).status()
    assert not status.available
    assert "not reachable" in status.detail


def test_status_with_no_models_installed(tmp_path):
    session = FakeSession(get_response=FakeResponse(200, {"models": []}))
    status = provider(tmp_path, session).status()
    assert status.available
    assert not status.model_present


def test_complete_json_success(tmp_path):
    session = FakeSession(post_responses=[FakeResponse(200, {"message": {"content": '{"ok": true}'}})])
    instance = provider(tmp_path, session)
    assert instance.complete_json("system", "user") == '{"ok": true}'
    assert session.last_json["format"] == "json"
    assert session.last_json["stream"] is False
    assert session.last_json["model"] == "qwen2.5:1.5b-instruct"


def test_transient_500_is_retried(tmp_path):
    session = FakeSession(
        post_responses=[
            FakeResponse(500, text="boom"),
            FakeResponse(200, {"message": {"content": '{"ok": true}'}}),
        ]
    )
    instance = provider(tmp_path, session)
    assert instance.complete_json("s", "u") == '{"ok": true}'
    assert session.post_calls == 2


def test_missing_model_is_not_retried(tmp_path):
    session = FakeSession(post_responses=[FakeResponse(404, text="model not found")])
    instance = provider(tmp_path, session)
    with pytest.raises(LLMUnavailableError) as excinfo:
        instance.complete_json("s", "u")
    assert session.post_calls == 1
    assert "ollama pull" in str(excinfo.value)


def test_connection_error_is_retried_then_unavailable(tmp_path):
    session = FakeSession(
        post_responses=[requests.ConnectionError("x"), requests.ConnectionError("x"), requests.ConnectionError("x")]
    )
    instance = provider(tmp_path, session)
    with pytest.raises(LLMUnavailableError):
        instance.complete_json("s", "u")
    assert session.post_calls == 3  # max_retries=2 -> 3 attempts


def test_timeout_is_unavailable(tmp_path):
    session = FakeSession(post_responses=[requests.Timeout("slow"), requests.Timeout("slow"), requests.Timeout("slow")])
    instance = provider(tmp_path, session)
    with pytest.raises(LLMUnavailableError):
        instance.complete_json("s", "u")


def test_empty_completion_raises(tmp_path):
    session = FakeSession(post_responses=[FakeResponse(200, {"message": {"content": "   "}})])
    instance = provider(tmp_path, session)
    with pytest.raises(LLMError):
        instance.complete_json("s", "u")


def test_client_error_is_not_retried(tmp_path):
    session = FakeSession(post_responses=[FakeResponse(400, text="bad request")])
    instance = provider(tmp_path, session)
    with pytest.raises(LLMError):
        instance.complete_json("s", "u")
    assert session.post_calls == 1


def test_null_provider_always_unavailable():
    status = NullProvider().status()
    assert not status.available
    assert not status.model_present
