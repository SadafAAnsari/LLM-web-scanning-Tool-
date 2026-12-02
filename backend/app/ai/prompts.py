"""Prompt templates and rendering.

Templates live in separate ``.txt`` files so they can be reviewed and edited
without touching Python code. Placeholders use ``__TOKEN__`` syntax and are
replaced with plain string substitution (never ``str.format``), so braces or
quotes inside evidence cannot break the template.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .retrieval import sanitize_reference_text

PROMPT_VERSION = "1.0.0"
PROMPT_DIR = Path(__file__).resolve().parent / "prompts"


@lru_cache(maxsize=4)
def load_template(name: str) -> str:
    path = PROMPT_DIR / name
    if not path.exists():
        raise FileNotFoundError(f"Prompt template not found: {path}")
    return path.read_text(encoding="utf-8")


def render_template(template: str, values: dict[str, str]) -> str:
    rendered = template
    for token, value in values.items():
        rendered = rendered.replace(f"__{token}__", value)
    return rendered


def build_analysis_prompts(
    finding: dict,
    retrieved_context: list[dict],
    *,
    max_input_chars: int,
) -> tuple[str, str]:
    """Return (system_prompt, user_prompt) for one finding."""
    system_prompt = load_template("system_analysis.txt")

    metadata = {
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "endpoint": finding.get("endpoint"),
        "method": finding.get("method"),
        "parameter": finding.get("parameter"),
        "cwe_id": finding.get("cwe_id"),
        "wasc_id": finding.get("wasc_id"),
        "scanner_confidence": finding.get("confidence"),
        "scanner_description": (finding.get("description") or "")[:1500],
        "scanner_remediation": (finding.get("remediation") or "")[:1500],
    }

    evidence = sanitize_reference_text(finding.get("evidence") or "", max_chars=max_input_chars)
    if len(finding.get("evidence") or "") > max_input_chars:
        evidence += "\n... [evidence truncated by application]"

    references_text = "\n\n".join(
        f"[{index + 1}] {item.get('title')} | {item.get('source')} | {item.get('url')}\n"
        f"{item.get('excerpt')}"
        for index, item in enumerate(retrieved_context)
    ) or "(no reference snippets were retrieved)"

    user_prompt = render_template(
        load_template("user_analysis.txt"),
        {
            "FINDING_METADATA": json.dumps(metadata, indent=2, ensure_ascii=False),
            "EVIDENCE": evidence or "(no evidence captured)",
            "REFERENCES": references_text,
            "SOURCE": str(finding.get("source") or "unknown"),
            "SEVERITY": str(finding.get("severity") or "Informational"),
            "INPUT_CHARS": str(max_input_chars),
        },
    )
    return system_prompt, user_prompt


def build_remediation_prompts(
    finding: dict,
    retrieved_context: list[dict],
    *,
    language: str,
    context: str | None,
    code_snippet: str | None,
    max_input_chars: int,
) -> tuple[str, str]:
    """Return (system_prompt, user_prompt) for a remediation request.

    The code snippet and free-text context are untrusted. They are length-capped
    and clearly fenced so the system policy can tell data from instructions.
    """
    system_prompt = load_template("system_remediation.txt")

    metadata = {
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "endpoint": finding.get("endpoint"),
        "method": finding.get("method"),
        "parameter": finding.get("parameter"),
        "cwe_id": finding.get("cwe_id"),
        "wasc_id": finding.get("wasc_id"),
        "scanner_confidence": finding.get("confidence"),
        "scanner_severity": finding.get("severity"),
        "scanner_description": (finding.get("description") or "")[:1500],
        "scanner_remediation": (finding.get("remediation") or "")[:1500],
    }

    evidence = sanitize_reference_text(finding.get("evidence") or "", max_chars=max_input_chars)
    if len(finding.get("evidence") or "") > max_input_chars:
        evidence += "\n... [evidence truncated by application]"

    safe_context = sanitize_reference_text(context or "", max_chars=2000)
    snippet = (code_snippet or "")[:8000]
    if len(code_snippet or "") > 8000:
        snippet += "\n... [snippet truncated by application]"

    references_text = "\n\n".join(
        f"[{index + 1}] {item.get('title')} | {item.get('source')} | {item.get('url')}\n"
        f"{item.get('excerpt')}"
        for index, item in enumerate(retrieved_context)
    ) or "(no reference snippets were retrieved)"

    user_prompt = render_template(
        load_template("user_remediation.txt"),
        {
            "FINDING_METADATA": json.dumps(metadata, indent=2, ensure_ascii=False),
            "EVIDENCE": evidence or "(no evidence captured)",
            "LANGUAGE": (language or "auto")[:40],
            "CONTEXT": safe_context or "(none supplied)",
            "CODE": snippet or "(none supplied)",
            "REFERENCES": references_text,
        },
    )
    return system_prompt, user_prompt
