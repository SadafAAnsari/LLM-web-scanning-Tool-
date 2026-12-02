from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .finding import ReferenceItem


class RemediationRequest(BaseModel):
    """Optional developer context for the remediation assistant.

    Snippets are sent to the model but never stored. Credentials must not be
    included; the backend rejects obviously secret-looking keys.
    """

    model_config = ConfigDict(extra="forbid")

    language: str = Field(default="auto", max_length=40)
    code_snippet: str | None = Field(default=None, max_length=8000)
    context: str | None = Field(default=None, max_length=2000)


class RemediationOutput(BaseModel):
    """Validated structured remediation advice.

    The model is asked to propose fixes only. The application never applies
    them and never claims a system has been patched.
    """

    model_config = ConfigDict(extra="ignore")

    language: str = Field(default="text", max_length=40)
    explanation: str = Field(min_length=10, max_length=4000)
    root_cause: str = Field(min_length=5, max_length=3000)
    risk: str = Field(min_length=5, max_length=3000)
    remediation_steps: list[str] = Field(default_factory=list, max_length=12)
    secure_coding: list[str] = Field(default_factory=list, max_length=12)
    before_code: str = Field(default="", max_length=6000)
    after_code: str = Field(default="", max_length=6000)
    testing_steps: list[str] = Field(default_factory=list, max_length=10)
    verification_steps: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=8)
    references: list[ReferenceItem] = Field(default_factory=list, max_length=8)

    @field_validator("remediation_steps", "secure_coding", "testing_steps", "verification_steps", "limitations")
    @classmethod
    def _clean_list(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = str(item).strip()
            if text:
                cleaned.append(text[:1200])
        return cleaned[:12]

    @field_validator("before_code", "after_code")
    @classmethod
    def _fence_code(cls, value: str) -> str:
        text = (value or "").strip()
        if len(text) > 6000:
            text = text[:6000] + "\n… [truncated by application]"
        return text


class RemediationAdviceOut(BaseModel):
    id: str
    finding_id: str
    status: str
    provider: str
    model: str | None
    language: str
    explanation: str | None
    root_cause: str | None
    risk: str | None
    remediation_steps: list[str]
    secure_coding: list[str]
    before_code: str | None
    after_code: str | None
    testing_steps: list[str]
    verification_steps: list[str]
    limitations: list[str]
    references: list[dict]
    error_message: str | None
    prompt_version: str
    duration_ms: float | None
    created_at: str
    completed_at: str | None
    disclaimer: str = (
        "AI-generated proposal only. Nothing was changed automatically. A human must review, "
        "test and approve any code or configuration change."
    )


RemediationStatus = Literal["pending", "completed", "failed", "unavailable", "disabled"]
