from __future__ import annotations

from app.services.redaction import (
    REDACTED,
    redact_cookie_header,
    redact_header,
    redact_headers,
    redact_text,
    redact_url,
)


def test_sensitive_headers_are_fully_redacted():
    headers = {
        "Authorization": "Bearer abcdefghijklmnop",
        "Set-Cookie": "sid=secretvalue; HttpOnly",
        "X-Api-Key": "key-123",
        "Content-Type": "text/html",
    }
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == REDACTED
    assert redacted["Set-Cookie"] == REDACTED
    assert redacted["X-Api-Key"] == REDACTED
    assert redacted["Content-Type"] == "text/html"


def test_redact_header_is_case_insensitive():
    assert redact_header("Cookie", "sid=abc") == REDACTED
    assert redact_header("x-csrf-token", "abc") == REDACTED


def test_jwt_is_removed_from_free_text():
    text = "found token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop in the response"
    redacted = redact_text(text)
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert REDACTED in redacted


def test_bearer_and_basic_tokens_are_removed():
    assert "abc123456789" not in redact_text("Authorization: Bearer abc123456789")
    assert "dXNlcjpwYXNz" not in redact_text("Authorization: Basic dXNlcjpwYXNz")


def test_password_like_values_are_redacted():
    redacted = redact_text("password=hunter2; username=alice")
    assert "hunter2" not in redacted


def test_cookie_header_keeps_names_and_flags():
    redacted = redact_cookie_header("session=abcdef; Path=/; HttpOnly; SameSite=Lax")
    assert "abcdef" not in redacted
    assert "session=" in redacted
    assert "HttpOnly" in redacted
    assert "SameSite=Lax" in redacted


def test_sensitive_query_parameters_are_redacted():
    url = "http://localhost:3000/api?token=abc&user=bob&api_key=xyz"
    redacted = redact_url(url)
    assert "token=[REDACTED]" in redacted
    assert "api_key=[REDACTED]" in redacted
    assert "user=bob" in redacted


def test_truncation_is_marked():
    redacted = redact_text("B" * 500, max_chars=100)
    assert "[truncated" in redacted
    assert len(redacted) < 200


def test_benign_evidence_is_not_mangled():
    evidence = "Cache-Control: no-store\nContent-Type: text/html; charset=utf-8\nX-Frame-Options: DENY"
    assert redact_text(evidence) == evidence
