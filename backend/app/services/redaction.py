"""Secret and PII redaction helpers.

Scanner evidence, logs and anything sent to the LLM pass through here first.
The functions are intentionally conservative: it is better to redact a benign
value than to leak a session token into a prompt or a stored report.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "apikey",
    "authentication",
}

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "password",
    "passwd",
    "pwd",
    "secret",
    "session",
    "sessionid",
    "sid",
    "auth",
    "signature",
    "sig",
}

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # JWT / bearer tokens
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), f"Bearer {REDACTED}"),
    # key=value / "key": "value" style secrets
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"session[_-]?id|auth[_-]?token)\b(\s*[:=]\s*)(\"?[^\s\"'&;,]+\"?)"
        ),
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}",
    ),
    # Long hex/base64 looking values in URL query strings
    (re.compile(r"(?i)\b([a-z0-9_-]*(?:token|key|secret|sig)=)[^&\s]+"), lambda m: f"{m.group(1)}{REDACTED}"),
    # Basic auth header value
    (re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}"), f"Basic {REDACTED}"),
]

_COOKIE_PAIR = re.compile(r"(?i)((?:^|;\s*)([^=;\s]+)=)([^;]*)")


def redact_header(name: str, value: str) -> str:
    if name.strip().lower() in SENSITIVE_HEADERS:
        return REDACTED
    return redact_text(value, max_chars=500)


def redact_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return {str(name): redact_header(str(name), str(value)) for name, value in items}


def redact_cookie_header(value: str) -> str:
    """Keep cookie names and attributes, redact cookie values."""

    def _replace(match: re.Match[str]) -> str:
        name = match.group(2)
        if name.strip().lower() in {"expires", "max-age", "path", "domain", "samesite", "secure", "httponly"}:
            return match.group(0)
        return f"{match.group(1)}{REDACTED}"

    return _COOKIE_PAIR.sub(_replace, value)


def redact_text(value: str, max_chars: int = 4000) -> str:
    if value is None:
        return ""
    text = str(value)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n... [truncated, {len(text) - max_chars} characters omitted]"
    return text


def redact_url(url: str) -> str:
    if "?" not in url:
        return url
    base, _, query = url.partition("?")
    parts: list[str] = []
    for pair in query.split("&"):
        if "=" not in pair:
            parts.append(pair)
            continue
        key, _, _value = pair.partition("=")
        if key.strip().lower() in SENSITIVE_QUERY_KEYS:
            parts.append(f"{key}={REDACTED}")
        else:
            parts.append(pair)
    return f"{base}?{'&'.join(parts)}"
