"""Configurable language-model client.

Ollama is the default provider. The provider is an interface (``LLMProvider``)
so another OpenAI-compatible backend could be added without touching the scan
pipeline. Nothing here is provider-specific outside ``OllamaProvider``.

Design rules implemented here:
* explicit availability + model checks before any prompt is sent,
* request timeouts,
* retries only for transient failures (connection errors, timeouts, 5xx, 429),
* no retries for authentication/validation errors or missing models,
* all failures surfaced as typed exceptions with actionable messages.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Protocol

import requests

from ..config import Settings


class LLMError(RuntimeError):
    """Non-transient model error."""


class LLMUnavailableError(LLMError):
    """The model service or the configured model is not available."""


@dataclass
class ProviderStatus:
    available: bool
    model_present: bool
    detail: str
    models: list[str] = field(default_factory=list)


class LLMProvider(Protocol):
    name: str

    def status(self) -> ProviderStatus: ...

    def complete_json(self, system_prompt: str, user_prompt: str) -> str: ...


class OllamaProvider:
    name = "ollama"

    def __init__(self, settings: Settings, session: requests.Session | None = None) -> None:
        self.settings = settings
        self.base_url = settings.ollama_base_url
        self.model = settings.ollama_model
        self.timeout = settings.ollama_timeout_seconds
        self.max_retries = max(0, settings.ollama_max_retries)
        self._session = session or requests.Session()
        self._sleep = time.sleep

    # ------------------------------------------------------------------
    def status(self) -> ProviderStatus:
        try:
            response = self._session.get(f"{self.base_url}/api/tags", timeout=min(5.0, self.timeout))
        except requests.RequestException as exc:
            return ProviderStatus(
                available=False,
                model_present=False,
                detail=(
                    f"Ollama is not reachable at {self.base_url} ({type(exc).__name__}). "
                    "Start Ollama or set AI_ENABLED=false. Conventional scanner findings remain available."
                ),
            )

        if response.status_code != 200:
            return ProviderStatus(
                available=False,
                model_present=False,
                detail=f"Ollama responded with HTTP {response.status_code} at {self.base_url}.",
            )

        try:
            payload = response.json()
        except ValueError:
            return ProviderStatus(
                available=False,
                model_present=False,
                detail="Ollama returned invalid JSON from /api/tags.",
            )

        models = sorted(
            str(model.get("name", "")).strip()
            for model in payload.get("models", [])
            if isinstance(model, dict) and model.get("name")
        )
        if not models:
            return ProviderStatus(
                available=True,
                model_present=False,
                detail=f"Ollama is running but no models are installed. Run: ollama pull {self.model}",
                models=models,
            )

        present = self._model_installed(models)
        detail = (
            f"Ollama reachable; model '{self.model}' is installed."
            if present
            else f"Ollama reachable but model '{self.model}' is not installed. Run: ollama pull {self.model}"
        )
        return ProviderStatus(available=True, model_present=present, detail=detail, models=models)

    def _model_installed(self, models: list[str]) -> bool:
        if self.model in models:
            return True
        # Allow "llama3.2" to match "llama3.2:latest".
        if ":" not in self.model:
            return any(name.split(":")[0] == self.model for name in models)
        return False

    # ------------------------------------------------------------------
    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.settings.ai_temperature,
                "num_predict": 900,
            },
            "keep_alive": "10m",
        }

        last_error: str = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                response = self._session.post(
                    f"{self.base_url}/api/chat", json=payload, timeout=self.timeout
                )
            except requests.Timeout:
                last_error = f"Ollama request timed out after {self.timeout:.0f}s"
                if attempt < self.max_retries:
                    self._sleep(0.5 * (2**attempt))
                    continue
                raise LLMUnavailableError(last_error) from None
            except requests.RequestException as exc:
                last_error = f"Ollama request failed ({type(exc).__name__})"
                if attempt < self.max_retries:
                    self._sleep(0.5 * (2**attempt))
                    continue
                raise LLMUnavailableError(
                    f"{last_error}. Is Ollama running at {self.base_url}?"
                ) from exc

            if response.status_code == 404:
                raise LLMUnavailableError(
                    f"Ollama does not have model '{self.model}'. Run: ollama pull {self.model}"
                )
            if response.status_code in (429, 500, 502, 503, 504):
                last_error = f"Ollama returned transient HTTP {response.status_code}"
                if attempt < self.max_retries:
                    self._sleep(0.5 * (2**attempt))
                    continue
                raise LLMError(last_error)
            if response.status_code != 200:
                detail = response.text[:300]
                raise LLMError(f"Ollama returned HTTP {response.status_code}: {detail}")

            try:
                body = response.json()
            except ValueError as exc:
                raise LLMError("Ollama returned a non-JSON HTTP body") from exc

            content = (body.get("message") or {}).get("content") or body.get("response") or ""
            if not str(content).strip():
                raise LLMError("Ollama returned an empty completion")
            return str(content)

        raise LLMError(last_error)  # pragma: no cover - loop always returns/raises


class NullProvider:
    """Provider used when AI is disabled; always reports unavailability."""

    name = "disabled"

    def __init__(self, detail: str = "AI analysis is disabled by configuration.") -> None:
        self._detail = detail

    def status(self) -> ProviderStatus:
        return ProviderStatus(available=False, model_present=False, detail=self._detail)

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:  # pragma: no cover
        raise LLMUnavailableError(self._detail)
