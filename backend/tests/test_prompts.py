"""Tests for prompt rendering.

Prompts carry untrusted scanner evidence into a model call. The tests pin the
guarantees that make that safe: placeholders are substituted literally, braces
in evidence cannot break the template, and oversized input is truncated with an
explicit marker.
"""

from __future__ import annotations

import pytest

from app.ai.prompts import (
    PROMPT_VERSION,
    build_analysis_prompts,
    build_remediation_prompts,
    load_template,
    render_template,
)


def _finding(**overrides) -> dict:
    values = dict(
        rule_id="PY-HDR-001",
        title="Missing CSP",
        category="Security headers",
        endpoint="http://localhost:3000/",
        method="GET",
        parameter=None,
        cwe_id="693",
        wasc_id=None,
        confidence="High",
        severity="Low",
        description="The response has no CSP.",
        remediation="Add a CSP.",
        evidence="Content-Security-Policy: (absent)",
        source="python",
    )
    values.update(overrides)
    return values


# --- render_template / load_template ---------------------------------------


def test_render_template_substitutes_named_tokens() -> None:
    assert render_template("a __X__ b __Y__", {"X": "1", "Y": "2"}) == "a 1 b 2"


def test_render_template_does_not_evaluate_braces() -> None:
    rendered = render_template("payload __EVIDENCE__", {"EVIDENCE": "{not.format}"})
    assert rendered == "payload {not.format}"


def test_render_template_leaves_unknown_tokens_untouched() -> None:
    assert render_template("__UNKNOWN__", {"X": "1"}) == "__UNKNOWN__"


def test_a_missing_template_raises() -> None:
    with pytest.raises(FileNotFoundError):
        load_template("does-not-exist.txt")


def test_the_prompt_version_is_set() -> None:
    assert PROMPT_VERSION


# --- build_analysis_prompts ------------------------------------------------


def test_analysis_prompts_include_the_finding_metadata() -> None:
    system_prompt, user_prompt = build_analysis_prompts(
        _finding(), [], max_input_chars=2000
    )
    assert system_prompt
    assert "PY-HDR-001" in user_prompt
    assert "Missing CSP" in user_prompt
    assert "Content-Security-Policy: (absent)" in user_prompt


def test_analysis_prompts_note_when_no_evidence_was_captured() -> None:
    _, user_prompt = build_analysis_prompts(
        _finding(evidence=""), [], max_input_chars=2000
    )
    assert "(no evidence captured)" in user_prompt


def test_analysis_prompts_truncate_oversized_evidence() -> None:
    _, user_prompt = build_analysis_prompts(
        _finding(evidence="x" * 3000), [], max_input_chars=100
    )
    assert "[evidence truncated by application]" in user_prompt
    assert "x" * 3000 not in user_prompt


def test_analysis_prompts_render_retrieved_references() -> None:
    _, user_prompt = build_analysis_prompts(
        _finding(),
        [
            {
                "title": "CSP Cheat Sheet",
                "source": "OWASP",
                "url": "https://cheatsheetseries.owasp.org/",
                "excerpt": "Use a restrictive policy.",
            }
        ],
        max_input_chars=2000,
    )
    assert "CSP Cheat Sheet" in user_prompt
    assert "[1]" in user_prompt


def test_analysis_prompts_state_when_no_references_were_retrieved() -> None:
    _, user_prompt = build_analysis_prompts(_finding(), [], max_input_chars=2000)
    assert "(no reference snippets were retrieved)" in user_prompt


# --- build_remediation_prompts --------------------------------------------


def test_remediation_prompts_fence_the_supplied_code() -> None:
    _, user_prompt = build_remediation_prompts(
        _finding(),
        [],
        language="python",
        context="Django middleware",
        code_snippet="def view(request): pass",
        max_input_chars=2000,
    )
    assert "def view(request): pass" in user_prompt
    assert "python" in user_prompt
    assert "Django middleware" in user_prompt


def test_remediation_prompts_truncate_an_oversized_snippet() -> None:
    _, user_prompt = build_remediation_prompts(
        _finding(),
        [],
        language="python",
        context=None,
        code_snippet="y" * 9000,
        max_input_chars=2000,
    )
    assert "[snippet truncated by application]" in user_prompt
    assert "y" * 9000 not in user_prompt


def test_remediation_prompts_mark_missing_context_and_code() -> None:
    _, user_prompt = build_remediation_prompts(
        _finding(),
        [],
        language="auto",
        context=None,
        code_snippet=None,
        max_input_chars=2000,
    )
    assert "(none supplied)" in user_prompt
