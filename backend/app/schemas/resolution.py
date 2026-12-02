from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ResolutionReference(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    url: str = Field(min_length=8, max_length=400)

    @field_validator("url")
    @classmethod
    def _https_only(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("reference URL must start with https://")
        return value


class ResolutionPhase(BaseModel):
    phase: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=200)
    actions: list[str] = Field(min_length=1, max_length=10)


class ResolutionGuide(BaseModel):
    """Deterministic, rule/category based remediation roadmap.

    The guide never contains response evidence or an exploit claim; it is
    available even when the language model is unavailable.
    """

    finding_id: str
    rule_id: str
    title: str
    category: str
    source: str
    severity: str
    confidence: str | None = None
    generated_from: Literal["rule", "category", "generic"]
    summary: str
    why_it_matters: str
    effort: Literal["Low", "Medium", "High"]
    owner: str
    quick_hints: list[str] = Field(default_factory=list)
    phases: list[ResolutionPhase] = Field(default_factory=list)
    acceptance_criteria: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    pitfalls: list[str] = Field(default_factory=list)
    references: list[ResolutionReference] = Field(default_factory=list)
    checklist: list[str] = Field(default_factory=list)
    notice: str
