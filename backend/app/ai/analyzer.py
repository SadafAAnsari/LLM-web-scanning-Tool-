"""AI triage service.

The LLM explains a finding; it never creates findings, never alters scanner
severity and never marks anything as human-verified. All model output is
validated against :class:`AiAnalysisOutput` before it is stored.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from pydantic import ValidationError

from ..config import Settings
from ..constants import AiStatus
from ..schemas.finding import AiAnalysisOutput
from ..schemas.remediation import RemediationOutput
from .llm_client import LLMError, LLMProvider, LLMUnavailableError, OllamaProvider, ProviderStatus
from .prompts import PROMPT_VERSION, build_analysis_prompts, build_remediation_prompts
from .retrieval import KnowledgeBase, RetrievedDoc, sanitize_reference_text

logger = logging.getLogger(__name__)

ALLOWED_REFERENCE_HOSTS = {
    "owasp.org",
    "www.owasp.org",
    "cheatsheetseries.owasp.org",
    "cwe.mitre.org",
    "www.zaproxy.org",
    "zaproxy.org",
}


class AiDisabledError(RuntimeError):
    pass


@dataclass
class AnalysisOutcome:
    status: str
    provider: str
    model: str | None
    data: AiAnalysisOutput | None = None
    retrieved: list[dict] = field(default_factory=list)
    raw_output: str | None = None
    error: str | None = None
    duration_ms: float | None = None
    prompt_version: str = PROMPT_VERSION


@dataclass
class RemediationOutcome:
    status: str
    provider: str
    model: str | None
    data: RemediationOutput | None = None
    retrieved: list[dict] = field(default_factory=list)
    error: str | None = None
    duration_ms: float | None = None
    prompt_version: str = PROMPT_VERSION


def extract_json_object(text: str) -> dict:
    """Extract the first JSON object from a model response."""
    if not text or not text.strip():
        raise ValueError("model returned an empty response")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("no JSON object found in model response")
    candidate = cleaned[start : end + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("model response was not a JSON object")
    return parsed


def reference_is_allowed(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host in ALLOWED_REFERENCE_HOSTS


class AnalysisService:
    def __init__(
        self,
        settings: Settings,
        knowledge_base: KnowledgeBase,
        provider: LLMProvider | None = None,
    ) -> None:
        self.settings = settings
        self.knowledge_base = knowledge_base
        self.provider = provider or OllamaProvider(settings)

    # ------------------------------------------------------------------
    def availability(self) -> ProviderStatus:
        if not self.settings.ai_enabled:
            return ProviderStatus(
                available=False,
                model_present=False,
                detail="AI analysis is disabled (AI_ENABLED=false). Scanner findings remain available.",
            )
        return self.provider.status()

    def retrieve(self, finding: dict) -> list[RetrievedDoc]:
        return self.knowledge_base.search(
            rule_id=str(finding.get("rule_id") or ""),
            title=str(finding.get("title") or ""),
            category=str(finding.get("category") or ""),
            evidence=str(finding.get("evidence") or ""),
            cwe_id=str(finding.get("cwe_id") or ""),
            limit=self.settings.ai_max_retrieved_docs,
        )

    # ------------------------------------------------------------------
    def analyse(self, finding: dict) -> AnalysisOutcome:
        provider_name = getattr(self.provider, "name", "unknown")
        model = getattr(self.provider, "model", None)

        if not self.settings.ai_enabled:
            return AnalysisOutcome(
                status=AiStatus.DISABLED,
                provider=provider_name,
                model=model,
                error="AI analysis is disabled by configuration.",
            )

        status = self.provider.status()
        if not status.available or not status.model_present:
            return AnalysisOutcome(
                status=AiStatus.UNAVAILABLE,
                provider=provider_name,
                model=model,
                error=status.detail,
            )

        retrieved = self.retrieve(finding)
        retrieved_context = [item.as_context() for item in retrieved]

        # Evidence is untrusted: the prompt builder strips instruction-like
        # lines and caps the length before anything reaches the model.
        safe_finding = dict(finding)
        system_prompt, user_prompt = build_analysis_prompts(
            safe_finding, retrieved_context, max_input_chars=self.settings.ai_max_input_chars
        )

        started = time.perf_counter()
        raw_output = ""
        try:
            raw_output = self.provider.complete_json(system_prompt, user_prompt)
            try:
                data = self._validate(raw_output)
            except (ValueError, ValidationError) as first_error:
                logger.info("AI output failed validation, attempting one repair: %s", first_error)
                repaired = self.provider.complete_json(
                    system_prompt,
                    user_prompt
                    + "\n\nYour previous response failed validation with this error:\n"
                    + str(first_error)[:600]
                    + "\nReturn only a corrected JSON object that satisfies the schema.",
                )
                raw_output = repaired
                data = self._validate(repaired)

            data, dropped = self._sanitise_references(data)
            if dropped:
                data.limitations.append(
                    f"{dropped} model-supplied reference(s) were removed because they were not from an "
                    "approved security-guidance domain."
                )

            duration = round((time.perf_counter() - started) * 1000, 1)
            return AnalysisOutcome(
                status=AiStatus.COMPLETED,
                provider=provider_name,
                model=model,
                data=data,
                retrieved=retrieved_context,
                raw_output=raw_output,
                duration_ms=duration,
            )

        except LLMUnavailableError as exc:
            logger.warning("LLM unavailable during analysis: %s", exc)
            return AnalysisOutcome(
                status=AiStatus.UNAVAILABLE,
                provider=provider_name,
                model=model,
                retrieved=retrieved_context,
                raw_output=raw_output or None,
                error=str(exc),
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
        except (LLMError, ValueError, ValidationError) as exc:
            logger.warning("AI analysis failed: %s", exc)
            return AnalysisOutcome(
                status=AiStatus.FAILED,
                provider=provider_name,
                model=model,
                retrieved=retrieved_context,
                raw_output=raw_output or None,
                error=f"AI output could not be validated: {exc}"[:1500],
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("Unexpected error during AI analysis")
            return AnalysisOutcome(
                status=AiStatus.FAILED,
                provider=provider_name,
                model=model,
                retrieved=retrieved_context,
                error=f"Unexpected AI error: {type(exc).__name__}"[:500],
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )

    # ------------------------------------------------------------------
    def recommend_remediation(
        self,
        finding: dict,
        *,
        language: str = "auto",
        context: str | None = None,
        code_snippet: str | None = None,
    ) -> RemediationOutcome:
        """Generate a reviewed-only remediation proposal for one finding."""
        provider_name = getattr(self.provider, "name", "unknown")
        model = getattr(self.provider, "model", None)

        if not self.settings.ai_enabled:
            return RemediationOutcome(
                status=AiStatus.DISABLED,
                provider=provider_name,
                model=model,
                error="AI remediation is disabled by configuration.",
            )

        status = self.provider.status()
        if not status.available or not status.model_present:
            return RemediationOutcome(
                status=AiStatus.UNAVAILABLE,
                provider=provider_name,
                model=model,
                error=status.detail,
            )

        retrieved = self.retrieve(finding)
        retrieved_context = [item.as_context() for item in retrieved]
        system_prompt, user_prompt = build_remediation_prompts(
            finding,
            retrieved_context,
            language=language,
            context=context,
            code_snippet=code_snippet,
            max_input_chars=self.settings.ai_max_input_chars,
        )

        started = time.perf_counter()
        try:
            raw_output = self.provider.complete_json(system_prompt, user_prompt)
            try:
                data = self._validate_remediation(raw_output)
            except (ValueError, ValidationError) as first_error:
                logger.info("Remediation output failed validation, attempting one repair: %s", first_error)
                repaired = self.provider.complete_json(
                    system_prompt,
                    user_prompt
                    + "\n\nYour previous response failed validation with this error:\n"
                    + str(first_error)[:600]
                    + "\nReturn only a corrected JSON object that satisfies the schema.",
                )
                raw_output = repaired
                data = self._validate_remediation(repaired)

            allowed, dropped = self._sanitise_remediation_references(data)
            if dropped:
                allowed.limitations.append(
                    f"{dropped} model-supplied reference(s) were removed because they were not from an "
                    "approved security-guidance domain."
                )
            duration = round((time.perf_counter() - started) * 1000, 1)
            return RemediationOutcome(
                status=AiStatus.COMPLETED,
                provider=provider_name,
                model=model,
                data=allowed,
                retrieved=retrieved_context,
                duration_ms=duration,
            )
        except LLMUnavailableError as exc:
            return RemediationOutcome(
                status=AiStatus.UNAVAILABLE,
                provider=provider_name,
                model=model,
                retrieved=retrieved_context,
                error=str(exc),
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
        except (LLMError, ValueError, ValidationError) as exc:
            return RemediationOutcome(
                status=AiStatus.FAILED,
                provider=provider_name,
                model=model,
                retrieved=retrieved_context,
                error=f"AI remediation output could not be validated: {exc}"[:1500],
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("Unexpected error during remediation")
            return RemediationOutcome(
                status=AiStatus.FAILED,
                provider=provider_name,
                model=model,
                error=f"Unexpected AI error: {type(exc).__name__}"[:500],
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )

    # ------------------------------------------------------------------
    @staticmethod
    def _validate(raw: str) -> AiAnalysisOutput:
        payload = extract_json_object(raw)
        return AiAnalysisOutput.model_validate(payload)

    @staticmethod
    def _validate_remediation(raw: str) -> RemediationOutput:
        payload = extract_json_object(raw)
        return RemediationOutput.model_validate(payload)

    @staticmethod
    def _sanitise_remediation_references(data: RemediationOutput) -> tuple[RemediationOutput, int]:
        allowed = []
        seen: set[str] = set()
        dropped = 0
        for reference in data.references:
            if not reference_is_allowed(reference.url) or reference.url in seen:
                dropped += 1
                continue
            seen.add(reference.url)
            allowed.append(reference)
        data.references = allowed
        return data, dropped

    @staticmethod
    def _sanitise_references(data: AiAnalysisOutput) -> tuple[AiAnalysisOutput, int]:
        allowed = []
        seen: set[str] = set()
        dropped = 0
        for reference in data.references:
            if not reference_is_allowed(reference.url):
                dropped += 1
                continue
            if reference.url in seen:
                continue
            seen.add(reference.url)
            allowed.append(reference)
        data.references = allowed
        return data, dropped
