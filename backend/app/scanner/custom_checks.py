"""Deterministic, non-destructive Python security configuration checks.

These checks only issue a handful of GET requests to the safe paths of the
selected authorised target. They never submit credentials, never attempt
injection and never follow redirects.

Each finding produced here is an *observation*. For example, a missing
Content-Security-Policy header is reported as a missing defence-in-depth header,
never as "XSS confirmed" - complex vulnerability classes are left to ZAP.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import time
from urllib.parse import urlparse

import requests

from ..config import Settings
from ..constants import Severity
from ..services.redaction import redact_headers, redact_text, redact_url
from .scope_guard import ApprovedTarget, validate_scan_url

USER_AGENT = "LLM-Web-Security-Scanner/1.0 (authorised university lab; passive checks)"
MAX_BODY_CHARS = 512_000
EVIDENCE_EXCERPT_CHARS = 600


class TargetUnreachableError(RuntimeError):
    """Raised when no approved endpoint could be reached."""


@dataclass
class RuleMeta:
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    remediation: str
    reference_url: str
    cwe_id: str | None = None


@dataclass
class CheckFinding:
    rule_id: str
    title: str
    category: str
    endpoint: str
    severity: str
    confidence: str
    evidence: str
    description: str
    remediation: str
    reference_url: str
    cwe_id: str | None = None
    method: str = "GET"
    parameter: str | None = None
    source: str = "python"


@dataclass
class HttpResponse:
    """Normalised response used by the checks (also handy for unit tests)."""

    url: str
    status_code: int
    headers: dict[str, str]
    body: str = ""
    set_cookies: list[str] = field(default_factory=list)
    elapsed_ms: float | None = None
    request_error: str | None = None

    @property
    def path(self) -> str:
        parsed = urlparse(self.url)
        return f"{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")


RULES: dict[str, RuleMeta] = {
    "PY-HDR-001": RuleMeta(
        title="Content-Security-Policy header is missing",
        category="Security headers",
        severity=Severity.MEDIUM,
        confidence="high",
        description=(
            "The HTML response does not define a Content-Security-Policy header or meta policy. "
            "CSP is a defence-in-depth control that restricts which scripts, styles and frames a "
            "page may load. Its absence does not by itself prove that cross-site scripting is "
            "possible; it means one important mitigation layer is unavailable."
        ),
        remediation=(
            "Define a restrictive Content-Security-Policy, starting in report-only mode, "
            "then enforce it with nonce- or hash-based script allow-listing."
        ),
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        cwe_id="693",
    ),
    "PY-HDR-002": RuleMeta(
        title="Strict-Transport-Security header is missing",
        category="Transport security",
        severity=Severity.MEDIUM,
        confidence="high",
        description=(
            "The HTTPS response does not send Strict-Transport-Security. Without HSTS a browser "
            "may be downgraded to plaintext HTTP on subsequent visits."
        ),
        remediation=(
            "Send Strict-Transport-Security with a suitable max-age on all HTTPS responses, "
            "and only add includeSubDomains/preload after verifying every subdomain supports HTTPS."
        ),
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        cwe_id="319",
    ),
    "PY-HDR-003": RuleMeta(
        title="X-Content-Type-Options header is missing",
        category="Security headers",
        severity=Severity.LOW,
        confidence="high",
        description=(
            "The response omits X-Content-Type-Options: nosniff. Browsers may then MIME-sniff a "
            "response and interpret it as a different content type than declared."
        ),
        remediation="Add `X-Content-Type-Options: nosniff` to all responses.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        cwe_id="693",
    ),
    "PY-HDR-004": RuleMeta(
        title="Referrer-Policy header is missing",
        category="Security headers",
        severity=Severity.LOW,
        confidence="high",
        description=(
            "No Referrer-Policy is set, so the browser default may leak full URLs, including "
            "query parameters, to third-party sites."
        ),
        remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        cwe_id="200",
    ),
    "PY-HDR-005": RuleMeta(
        title="Clickjacking protection is missing",
        category="Security headers",
        severity=Severity.MEDIUM,
        confidence="high",
        description=(
            "Neither X-Frame-Options nor a CSP frame-ancestors directive restricts framing. "
            "The page may therefore be embedded by another origin (clickjacking)."
        ),
        remediation=(
            "Set `Content-Security-Policy: frame-ancestors 'self'` and, for older browsers, "
            "`X-Frame-Options: SAMEORIGIN`."
        ),
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        cwe_id="1021",
    ),
    "PY-CKI-001": RuleMeta(
        title="Cookie is missing the HttpOnly flag",
        category="Cookie configuration",
        severity=Severity.MEDIUM,
        confidence="high",
        description=(
            "A cookie was set without HttpOnly, so client-side JavaScript can read it. "
            "If the cookie carries a session identifier this increases the impact of any XSS."
        ),
        remediation="Set the HttpOnly attribute on all cookies that are not required by JavaScript.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        cwe_id="1004",
    ),
    "PY-CKI-002": RuleMeta(
        title="Cookie is missing the Secure flag",
        category="Cookie configuration",
        severity=Severity.MEDIUM,
        confidence="high",
        description=(
            "A cookie was set without the Secure attribute. Over plaintext HTTP such a cookie can "
            "be transmitted in clear text; with HTTPS enabled, Secure prevents accidental leakage."
        ),
        remediation="Serve the application over HTTPS and set the Secure attribute on every cookie.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        cwe_id="614",
    ),
    "PY-CKI-003": RuleMeta(
        title="Cookie is missing an explicit SameSite attribute",
        category="Cookie configuration",
        severity=Severity.LOW,
        confidence="high",
        description=(
            "No SameSite attribute was observed. Behaviour then depends on the browser default, "
            "which can leave the cookie attached to cross-site requests."
        ),
        remediation="Set `SameSite=Lax` or `SameSite=Strict` unless a documented cross-site flow requires None.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        cwe_id="1275",
    ),
    "PY-TRN-001": RuleMeta(
        title="Application is served over plaintext HTTP",
        category="Transport security",
        severity=Severity.INFORMATIONAL,
        confidence="high",
        description=(
            "The target was reached over HTTP, so traffic is not encrypted in transit. "
            "This is expected for the bundled Juice Shop lab and would be a finding in production."
        ),
        remediation=(
            "In production, redirect all HTTP traffic to HTTPS, enable HSTS and use a valid certificate. "
            "For the local lab, keep the container bound to localhost."
        ),
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        cwe_id="319",
    ),
    "PY-INF-001": RuleMeta(
        title="Server banner discloses software version",
        category="Information disclosure",
        severity=Severity.LOW,
        confidence="medium",
        description=(
            "The Server response header contains version information. This helps an attacker "
            "target known vulnerabilities, although it is not a vulnerability by itself."
        ),
        remediation="Configure the server to omit or generalise the Server header.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
        cwe_id="200",
    ),
    "PY-INF-002": RuleMeta(
        title="Technology fingerprinting header exposed",
        category="Information disclosure",
        severity=Severity.LOW,
        confidence="medium",
        description=(
            "A response header reveals the application framework or runtime. Fingerprinting lowers "
            "the effort required to select relevant exploits."
        ),
        remediation="Remove X-Powered-By, X-AspNet-Version and similar technology headers.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        cwe_id="200",
    ),
    "PY-CAC-001": RuleMeta(
        title="Potentially sensitive response has no explicit cache policy",
        category="Cache configuration",
        severity=Severity.LOW,
        confidence="low",
        description=(
            "An API or cookie-bearing response was returned without Cache-Control: no-store/private. "
            "Shared caches or browser history may retain data. This is an observation, not proof of exposure."
        ),
        remediation="Send `Cache-Control: no-store` on authenticated or sensitive responses.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        cwe_id="525",
    ),
    "PY-COR-001": RuleMeta(
        title="Permissive cross-origin resource sharing policy",
        category="Cross-origin policy",
        severity=Severity.MEDIUM,
        confidence="medium",
        description=(
            "A GET request carrying a synthetic Origin header was answered with an "
            "Access-Control-Allow-Origin value that reflects the caller or allows any origin. "
            "If credentials are also allowed, other sites could read responses on behalf of a "
            "signed-in user. This is an observation from one benign request, not proof of exploitability."
        ),
        remediation=(
            "Allow only the exact trusted origins and never combine a wildcard or reflected origin "
            "with Access-Control-Allow-Credentials: true."
        ),
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Cross-Origin_Resource_Sharing_Cheat_Sheet.html",
        cwe_id="942",
    ),
    "PY-ERR-001": RuleMeta(
        title="Server error response observed",
        category="Error handling",
        severity=Severity.MEDIUM,
        confidence="medium",
        description=(
            "The endpoint returned a 5xx response to a benign GET request. This may indicate an "
            "unhandled error path; it is not by itself evidence of an exploitable vulnerability."
        ),
        remediation="Handle errors gracefully and return a generic message without internal details.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
        cwe_id="755",
    ),
    "PY-ERR-002": RuleMeta(
        title="Stack trace or debug output detected in response",
        category="Error handling",
        severity=Severity.MEDIUM,
        confidence="low",
        description=(
            "The response body contains patterns commonly found in stack traces or debug output. "
            "The match is heuristic and should be verified manually before being treated as a leak."
        ),
        remediation="Disable debug mode in deployed environments and return generic error pages.",
        reference_url="https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
        cwe_id="209",
    ),
}

STACK_TRACE_MARKERS = (
    "traceback (most recent call last)",
    "at java.",
    "sqlexception",
    "org.springframework",
    "node_modules/",
    "stack trace:",
    "debug mode",
    "whitelabel error page",
)


def _meta_finding(rule_id: str, endpoint: str, evidence: str, *, severity: str | None = None) -> CheckFinding:
    meta = RULES[rule_id]
    return CheckFinding(
        rule_id=rule_id,
        title=meta.title,
        category=meta.category,
        endpoint=endpoint,
        severity=severity or meta.severity,
        confidence=meta.confidence,
        evidence=redact_text(evidence, max_chars=1500),
        description=meta.description,
        remediation=meta.remediation,
        reference_url=meta.reference_url,
        cwe_id=meta.cwe_id,
    )


def _header(resp: HttpResponse, name: str) -> str | None:
    return resp.headers.get(name.lower())


def is_html(resp: HttpResponse) -> bool:
    content_type = (_header(resp, "content-type") or "").lower()
    return "text/html" in content_type or "<html" in resp.body[:2000].lower()


def check_security_headers(resp: HttpResponse, scheme: str) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    endpoint = resp.path
    header_lines = "\n".join(
        f"{name}: {value}"
        for name, value in sorted(resp.headers.items())
        if name in {"content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "strict-transport-security"}
    )
    evidence_base = f"GET {endpoint} -> HTTP {resp.status_code}\n{header_lines or '(none of the checked security headers were present)'}"

    csp = _header(resp, "content-security-policy")
    if not csp and 'http-equiv="content-security-policy"' not in resp.body.lower().replace("'", '"'):
        findings.append(_meta_finding("PY-HDR-001", endpoint, evidence_base))

    if scheme == "https":
        hsts = _header(resp, "strict-transport-security")
        if not hsts:
            findings.append(_meta_finding("PY-HDR-002", endpoint, evidence_base))
        elif "max-age=0" in hsts.replace(" ", ""):
            findings.append(_meta_finding("PY-HDR-002", endpoint, f"{evidence_base}\nObserved HSTS: {hsts} (max-age=0 disables it)"))

    if "nosniff" not in (_header(resp, "x-content-type-options") or "").lower():
        findings.append(_meta_finding("PY-HDR-003", endpoint, evidence_base))

    if not _header(resp, "referrer-policy"):
        findings.append(_meta_finding("PY-HDR-004", endpoint, evidence_base))

    xfo = (_header(resp, "x-frame-options") or "").upper()
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if not frame_ancestors and xfo not in {"DENY", "SAMEORIGIN"}:
        findings.append(_meta_finding("PY-HDR-005", endpoint, evidence_base))

    return findings


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str | None]]:
    parts = [part.strip() for part in raw.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return "", {}
    name = parts[0].split("=", 1)[0].strip()
    attributes: dict[str, str | None] = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            attributes[part.strip().lower()] = None
    return name, attributes


def check_cookies(resp: HttpResponse, scheme: str) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    for raw_cookie in resp.set_cookies:
        name, attributes = parse_set_cookie(raw_cookie)
        if not name:
            continue
        safe_raw = redact_text(raw_cookie, max_chars=400)
        endpoint = resp.path

        if "httponly" not in attributes:
            findings.append(
                _meta_finding(
                    "PY-CKI-001",
                    endpoint,
                    f"Set-Cookie observed for cookie '{name}' without HttpOnly:\n{safe_raw}",
                )
            )

        if "secure" not in attributes:
            severity = Severity.MEDIUM if scheme == "https" else Severity.LOW
            findings.append(
                _meta_finding(
                    "PY-CKI-002",
                    endpoint,
                    f"Set-Cookie observed for cookie '{name}' without Secure (transport: {scheme}):\n{safe_raw}",
                    severity=severity,
                )
            )

        samesite = attributes.get("samesite")
        if not samesite:
            findings.append(
                _meta_finding(
                    "PY-CKI-003",
                    endpoint,
                    f"Set-Cookie observed for cookie '{name}' without SameSite:\n{safe_raw}",
                )
            )
        elif str(samesite).lower() == "none" and "secure" not in attributes:
            findings.append(
                _meta_finding(
                    "PY-CKI-003",
                    endpoint,
                    f"Cookie '{name}' uses SameSite=None without Secure, so browsers may reject or "
                    f"send it insecurely:\n{safe_raw}",
                    severity=Severity.MEDIUM,
                )
            )

    return findings


def check_transport(resp: HttpResponse, scheme: str) -> list[CheckFinding]:
    if scheme != "http":
        return []
    return [
        _meta_finding(
            "PY-TRN-001",
            "/",
            f"The approved target responded over http:// (HTTP {resp.status_code}).",
        )
    ]


def check_information_disclosure(resp: HttpResponse) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    server = _header(resp, "server")
    if server and any(character.isdigit() for character in server):
        findings.append(
            _meta_finding(
                "PY-INF-001",
                resp.path,
                f"GET {resp.path} -> HTTP {resp.status_code}\nServer: {server}",
            )
        )

    tech_headers = [
        f"{name}: {value}"
        for name, value in sorted(resp.headers.items())
        if name in {"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime"}
    ]
    if tech_headers:
        findings.append(
            _meta_finding(
                "PY-INF-002",
                resp.path,
                f"GET {resp.path} -> HTTP {resp.status_code}\n" + "\n".join(tech_headers),
            )
        )
    return findings


def check_cache_configuration(resp: HttpResponse) -> list[CheckFinding]:
    path = resp.path.split("?")[0]
    sensitive_path = path.startswith(("/api", "/rest", "/login", "/account")) or path.endswith(".json")
    if not sensitive_path and not resp.set_cookies:
        return []
    cache_control = (_header(resp, "cache-control") or "").lower()
    pragma = (_header(resp, "pragma") or "").lower()
    if "no-store" in cache_control or "private" in cache_control or "no-cache" in cache_control or "no-cache" in pragma:
        return []
    if resp.status_code >= 400:
        return []
    return [
        _meta_finding(
            "PY-CAC-001",
            resp.path,
            f"GET {resp.path} -> HTTP {resp.status_code}\n"
            f"Cache-Control: {cache_control or '(absent)'}\nContent-Type: {_header(resp, 'content-type') or '(absent)'}",
        )
    ]


def check_cors(resp: HttpResponse, request_origin: str) -> list[CheckFinding]:
    """Report a reflected or wildcard CORS policy observed on one benign GET."""
    allow_origin = (_header(resp, "access-control-allow-origin") or "").strip()
    if not allow_origin:
        return []
    credentials = (_header(resp, "access-control-allow-credentials") or "").strip().lower()
    reflected = allow_origin == request_origin
    wildcard = allow_origin == "*"
    if not reflected and not wildcard:
        return []
    if wildcard and credentials != "true":
        # `*` without credentials is a common, low-risk public API choice. It is
        # still recorded, but only at informational severity.
        severity = Severity.INFORMATIONAL
    else:
        severity = Severity.MEDIUM
    return [
        _meta_finding(
            "PY-COR-001",
            resp.path,
            f"GET {resp.path} with Origin: {request_origin} -> HTTP {resp.status_code}\n"
            f"Access-Control-Allow-Origin: {allow_origin}\n"
            f"Access-Control-Allow-Credentials: {credentials or '(absent)'}",
            severity=severity,
        )
    ]


def check_error_configuration(resp: HttpResponse) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    if resp.status_code >= 500:
        findings.append(
            _meta_finding(
                "PY-ERR-001",
                resp.path,
                f"GET {resp.path} -> HTTP {resp.status_code}\n"
                f"Body excerpt:\n{redact_text(resp.body[:EVIDENCE_EXCERPT_CHARS], max_chars=EVIDENCE_EXCERPT_CHARS)}",
            )
        )

    lowered = resp.body.lower()
    markers = [marker for marker in STACK_TRACE_MARKERS if marker in lowered]
    if markers:
        findings.append(
            _meta_finding(
                "PY-ERR-002",
                resp.path,
                f"GET {resp.path} -> HTTP {resp.status_code}\nMatched markers: {', '.join(markers)}\n"
                f"Body excerpt:\n{redact_text(resp.body[:EVIDENCE_EXCERPT_CHARS], max_chars=EVIDENCE_EXCERPT_CHARS)}",
            )
        )
    return findings


def analyse_response(resp: HttpResponse, scheme: str) -> list[CheckFinding]:
    """Run every deterministic check against one response."""
    findings: list[CheckFinding] = []
    findings.extend(check_transport(resp, scheme))
    if is_html(resp):
        findings.extend(check_security_headers(resp, scheme))
    findings.extend(check_cookies(resp, scheme))
    findings.extend(check_information_disclosure(resp))
    findings.extend(check_cache_configuration(resp))
    findings.extend(check_error_configuration(resp))
    return findings


# ---------------------------------------------------------------------------
# Network layer
# ---------------------------------------------------------------------------
def http_get(
    url: str, settings: Settings, extra_headers: dict[str, str] | None = None
) -> HttpResponse:
    """Perform one bounded, non-redirecting GET request.

    ``extra_headers`` exists so the deep profile can send a synthetic ``Origin``
    header for a CORS observation. No credentials or payloads are ever added.
    """
    session = requests.Session()
    session.max_redirects = 0
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/json;q=0.9,*/*;q=0.1"})
    if extra_headers:
        session.headers.update(extra_headers)
    try:
        with session.get(
            url,
            timeout=(5, settings.request_timeout_seconds),
            allow_redirects=False,
            stream=True,
            verify=True,
        ) as response:
            body_chunks: list[bytes] = []
            read = 0
            for chunk in response.iter_content(8192):
                body_chunks.append(chunk)
                read += len(chunk)
                if read >= min(settings.max_response_bytes, MAX_BODY_CHARS):
                    break
            raw_body = b"".join(body_chunks)
            encoding = response.encoding or "utf-8"
            try:
                body = raw_body.decode(encoding, errors="replace")
            except LookupError:
                body = raw_body.decode("utf-8", errors="replace")

            set_cookies: list[str] = []
            raw_headers = getattr(response.raw, "headers", None)
            if raw_headers is not None and hasattr(raw_headers, "getlist"):
                set_cookies = list(raw_headers.getlist("Set-Cookie"))

            return HttpResponse(
                url=url,
                status_code=response.status_code,
                headers={key.lower(): value for key, value in response.headers.items()},
                body=body,
                set_cookies=set_cookies,
                elapsed_ms=round(response.elapsed.total_seconds() * 1000, 1),
            )
    except requests.RequestException as exc:
        return HttpResponse(
            url=url,
            status_code=0,
            headers={},
            body="",
            request_error=redact_text(f"{type(exc).__name__}: {exc}", max_chars=300),
        )
    finally:
        session.close()


def _origin(url: str) -> str:
    """Return ``scheme://netloc`` so a custom path prefix is not duplicated."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def run_custom_checks(
    target: ApprovedTarget,
    mode: str,
    settings: Settings,
    fetcher: Callable[[str], HttpResponse] | None = None,
    deadline: float | None = None,
    depth: str = "standard",
    cors_fetcher: Callable[[str, dict[str, str]], HttpResponse] | None = None,
) -> list[CheckFinding]:
    """Run all checks against the target's safe paths.

    The deep profile adds one extra benign request: a GET of the first safe path
    carrying a synthetic ``Origin`` header, used only to observe the CORS policy.
    """
    base_url = target.internal_url(mode)
    scheme = urlparse(base_url).scheme
    origin = _origin(base_url)
    fetch = fetcher or (lambda url: http_get(url, settings))

    findings: list[CheckFinding] = []
    successes = 0
    errors: list[str] = []
    paths = list(target.safe_check_paths)[:5]
    budget_hit = False

    for path in paths:
        if deadline is not None and time.monotonic() >= deadline:
            budget_hit = True
            break
        url = validate_scan_url(origin + path, target, mode)
        response = fetch(url)
        if response.request_error:
            errors.append(f"{path}: {response.request_error}")
            continue
        successes += 1
        findings.extend(analyse_response(response, scheme))

    if successes == 0:
        detail = "; ".join(errors) or "no response"
        if budget_hit:
            detail = "the scan time budget was exhausted before the first check completed"
        raise TargetUnreachableError(
            f"Could not reach the target ({target.display_url}). {detail}"
        )

    # Deep profile: one extra GET with a synthetic Origin to observe CORS.
    if str(depth).lower() == "deep" and paths:
        remaining = deadline is None or time.monotonic() < deadline
        if remaining:
            probe_path = paths[0]
            probe_url = validate_scan_url(origin + probe_path, target, mode)
            origin_header = "https://sentinelai.invalid"
            if cors_fetcher is not None:
                cors_response = cors_fetcher(probe_url, {"Origin": origin_header})
            else:
                cors_response = http_get(
                    probe_url, settings, extra_headers={"Origin": origin_header}
                )
            if not cors_response.request_error:
                findings.extend(check_cors(cors_response, origin_header))

    # PY-TRN-001 describes the origin's transport, not an individual path, so a
    # multi-path check would otherwise record the same observation several
    # times. Keep the first instance only.
    transport_recorded = False
    unique: list[CheckFinding] = []
    for finding in findings:
        if finding.rule_id == "PY-TRN-001":
            if transport_recorded:
                continue
            transport_recorded = True
        unique.append(finding)
    findings = unique

    for finding in findings:
        # Keep URLs in evidence free of secrets, even for query-carrying paths.
        finding.endpoint = redact_url(finding.endpoint)
    return findings


def preview_requests(target: ApprovedTarget, mode: str) -> list[str]:
    """The exact URLs the Python checks would request (used in reports/tests)."""
    origin = _origin(target.internal_url(mode))
    return [origin + path for path in target.safe_check_paths[:5]]


__all__ = [
    "CheckFinding",
    "HttpResponse",
    "RULES",
    "TargetUnreachableError",
    "analyse_response",
    "check_cache_configuration",
    "check_cookies",
    "check_cors",
    "check_error_configuration",
    "check_information_disclosure",
    "check_security_headers",
    "check_transport",
    "http_get",
    "is_html",
    "parse_set_cookie",
    "preview_requests",
    "run_custom_checks",
    "redact_headers",
]
