"""Deterministic resolution roadmaps for stored findings.

The roadmap is intentionally rule/category based. It never reads the response
evidence, never invents observations and never claims that a weakness is
exploitable. This means the guidance is available even when the local language
model is offline, and it is reproducible for the same rule.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..schemas.resolution import ResolutionGuide, ResolutionPhase, ResolutionReference

NOTICE = (
    "This roadmap is deterministic: it is derived only from the scanner rule or category and the "
    "finding metadata. It does not add evidence, does not prove exploitability, and does not replace "
    "a human review or an authorised retest."
)


@dataclass(frozen=True)
class GuideContent:
    summary: str
    why_it_matters: str
    effort: str
    owner: str
    prepare: tuple[str, ...]
    fix: tuple[str, ...]
    verify: tuple[str, ...]
    prevent: tuple[str, ...]
    acceptance: tuple[str, ...]
    pitfalls: tuple[str, ...]
    references: tuple[tuple[str, str], ...] = field(default_factory=tuple)


def _ref(title: str, url: str) -> tuple[str, str]:
    return title, url


OWASP_HEADERS = _ref(
    "OWASP HTTP Security Response Headers Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
)
OWASP_CSP = _ref(
    "OWASP Content Security Policy Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
)
OWASP_TLS = _ref(
    "OWASP Transport Layer Security Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)
OWASP_SESSION = _ref(
    "OWASP Session Management Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
)
OWASP_ERRORS = _ref(
    "OWASP Error Handling Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
)
OWASP_XSS = _ref(
    "OWASP Cross Site Scripting Prevention Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
)
OWASP_CSRF = _ref(
    "OWASP Cross-Site Request Forgery Prevention Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
)
OWASP_CLICKJACK = _ref(
    "OWASP Clickjacking Defense Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
)
OWASP_ACCESS = _ref(
    "OWASP Authorization Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
)
OWASP_INPUT = _ref(
    "OWASP Input Validation Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
)
OWASP_FILE = _ref(
    "OWASP File Upload Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
)
OWASP_SQLI = _ref(
    "OWASP SQL Injection Prevention Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
)
OWASP_SSRF = _ref(
    "OWASP Server-Side Request Forgery Prevention Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
)
OWASP_DEPENDENCIES = _ref(
    "OWASP Vulnerable Dependency Management Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html",
)


RULE_GUIDES: dict[str, GuideContent] = {
    "PY-HDR-001": GuideContent(
        summary=(
            "Add a Content-Security-Policy (CSP) response header so the browser restricts which "
            "scripts, styles, frames and network destinations the page may use."
        ),
        why_it_matters=(
            "CSP is a defence-in-depth layer. It does not remove an injection bug, but it can stop "
            "many injected scripts from executing and limits the damage if one exists."
        ),
        effort="Medium",
        owner="Web application / platform engineer",
        prepare=(
            "Inventory the page types and the third-party origins they legitimately load (scripts, styles, fonts, images, frames, API calls).",
            "Choose a nonce- or hash-based approach for scripts; avoid relying on 'unsafe-inline' or 'unsafe-eval'.",
            "Decide where the header will be set once: application middleware, reverse proxy or CDN. Do not maintain three different policies.",
        ),
        fix=(
            "Start with Content-Security-Policy-Report-Only and a policy based on default-src 'self' plus only the origins you inventoried.",
            "Collect violation reports for representative user journeys and remove legitimate breakages before enforcing.",
            "Switch to the enforcing Content-Security-Policy header once the report-only policy is clean enough.",
            "Keep a documented exception list for any origin that is genuinely required, and review it periodically.",
        ),
        verify=(
            "Request a representative HTML page with curl -I or browser developer tools and confirm the enforcing header is present.",
            "Load the main user journeys with the browser console open and confirm there are no unexpected CSP violations.",
            "Re-run the passive scan and confirm the missing-CSP finding is no longer produced for the tested path.",
        ),
        prevent=(
            "Add the header to the central middleware or reverse-proxy template so new pages inherit it.",
            "Add a deployment smoke test that fails if the header is missing on the landing page.",
            "Document who owns the policy and how new third-party origins are approved.",
        ),
        acceptance=(
            "Every HTML response carries an enforcing Content-Security-Policy header.",
            "Report-only testing showed no blocking violations on the critical user journeys.",
            "No 'unsafe-inline' or 'unsafe-eval' is required for normal application behaviour.",
        ),
        pitfalls=(
            "Enforcing a strict policy without report-only testing commonly breaks inline scripts and third-party widgets.",
            "Adding 'unsafe-inline' to make the console quiet largely removes the protection.",
            "CSP is not a substitute for output encoding and input validation.",
        ),
        references=(OWASP_CSP, OWASP_HEADERS),
    ),
    "PY-HDR-002": GuideContent(
        summary=(
            "Send Strict-Transport-Security on HTTPS responses so browsers refuse to downgrade future "
            "requests for this host to plaintext HTTP."
        ),
        why_it_matters=(
            "Without HSTS, a network attacker can strip TLS on the first or a subsequent visit. HSTS "
            "makes the browser remember that this host must be reached over HTTPS."
        ),
        effort="Low",
        owner="Platform / infrastructure engineer",
        prepare=(
            "Confirm that every path and subdomain you intend to cover is reachable over valid HTTPS.",
            "Choose a max-age that fits your certificate and rollback process; a common starting point is 31536000 seconds (one year).",
            "Verify how the reverse proxy, CDN and application add response headers so the header is not duplicated or removed.",
        ),
        fix=(
            "Add Strict-Transport-Security: max-age=31536000 to all HTTPS responses.",
            "Add includeSubDomains only after every subdomain supports HTTPS.",
            "Add preload only after the domain satisfies the browser preload-list requirements and you accept the long rollback period.",
        ),
        verify=(
            "Request the site over HTTPS and confirm the header is present with the expected max-age.",
            "Request the site over HTTP and confirm it redirects to HTTPS before any sensitive content is served.",
            "Re-run the passive scan and confirm the HSTS finding is cleared.",
        ),
        prevent=(
            "Set HSTS in the shared TLS/edge configuration rather than in individual applications.",
            "Add certificate-expiry monitoring and a documented HSTS rollback plan.",
        ),
        acceptance=(
            "All HTTPS responses include Strict-Transport-Security with a non-zero max-age.",
            "Plain HTTP redirects to HTTPS for the tested host.",
            "Any includeSubDomains or preload decision is documented and verified.",
        ),
        pitfalls=(
            "Sending HSTS on a host that still has HTTP-only pages can lock users out of those pages.",
            "max-age=0 disables the protection and is not a fix.",
            "Preload is difficult to reverse; do not add it casually.",
        ),
        references=(OWASP_TLS, OWASP_HEADERS),
    ),
    "PY-HDR-003": GuideContent(
        summary=(
            "Add X-Content-Type-Options: nosniff so browsers stop MIME-sniffing responses into a "
            "different content type than the server declared."
        ),
        why_it_matters=(
            "MIME sniffing can turn an uploaded or reflected file into executable script in some "
            "browser contexts. nosniff closes that ambiguity."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "Identify every layer that serves responses: application, reverse proxy, CDN and static file host.",
            "Check that content types are already declared correctly, because nosniff makes wrong types fail rather than being guessed.",
        ),
        fix=(
            "Add X-Content-Type-Options: nosniff to all responses at the outermost shared layer.",
            "Correct any static asset or upload endpoint that currently relies on browser sniffing to display correctly.",
        ),
        verify=(
            "Request HTML, JavaScript, CSS and an uploaded file and confirm each response carries nosniff.",
            "Confirm the browser still renders the application and downloads files with the intended type.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Include the header in the shared security-header middleware or edge configuration.",
            "Add a header regression test to the deployment pipeline.",
        ),
        acceptance=(
            "All tested response types include X-Content-Type-Options: nosniff.",
            "No static asset or download depends on browser MIME sniffing.",
        ),
        pitfalls=(
            "Setting the header only on HTML leaves API and upload responses unprotected.",
            "A wrong Content-Type becomes a visible failure once sniffing is disabled, so fix types at the same time.",
        ),
        references=(OWASP_HEADERS,),
    ),
    "PY-HDR-004": GuideContent(
        summary=(
            "Set a Referrer-Policy that limits how much URL detail the browser sends to other origins."
        ),
        why_it_matters=(
            "The default referrer behaviour can leak full URLs, including query parameters and path "
            "segments, to third-party sites and analytics providers."
        ),
        effort="Low",
        owner="Web application / frontend engineer",
        prepare=(
            "Identify outbound links, analytics, payment and SSO flows that may depend on referrer data.",
            "Choose strict-origin-when-cross-origin as a balanced default, or a stricter policy if no cross-origin referrer is needed.",
        ),
        fix=(
            "Add Referrer-Policy: strict-origin-when-cross-origin (or stricter) to all responses.",
            "Apply a per-link referrerpolicy attribute only where a documented flow needs different behaviour.",
        ),
        verify=(
            "Inspect the response header in developer tools.",
            "Follow a cross-origin link and confirm the referrer no longer includes the full path and query string.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Set the policy centrally so new pages and APIs inherit it.",
            "Review any per-link override during code review.",
        ),
        acceptance=(
            "All tested responses include a Referrer-Policy header.",
            "Sensitive query parameters are not sent in the referrer to third-party origins.",
        ),
        pitfalls=(
            "no-referrer can break analytics or partner flows that legitimately rely on the referrer.",
            "Setting the header only on the landing page does not protect the rest of the application.",
        ),
        references=(OWASP_HEADERS,),
    ),
    "PY-HDR-005": GuideContent(
        summary=(
            "Prevent other origins from framing the application by using CSP frame-ancestors and, "
            "where needed, the legacy X-Frame-Options header."
        ),
        why_it_matters=(
            "If an attacker can frame the site, they can overlay disguised controls and trick a signed-in "
            "user into clicking them (clickjacking)."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "List any legitimate embedding scenarios, such as partner portals or internal dashboards.",
            "Decide whether only the same origin may frame the application or a specific allow-list is required.",
        ),
        fix=(
            "Add Content-Security-Policy: frame-ancestors 'self' (or a documented allow-list of origins).",
            "Add X-Frame-Options: SAMEORIGIN or DENY as a compatibility fallback for older clients.",
            "Remove any code that relies on being framed by an unapproved origin.",
        ),
        verify=(
            "Confirm both headers are present on HTML responses.",
            "Attempt to embed the page from a different origin in a test browser and confirm the frame is blocked.",
            "Confirm approved embedding scenarios still work, if any exist.",
        ),
        prevent=(
            "Set the directives centrally rather than per page.",
            "Review new embedding requirements as a security decision, not a frontend-only change.",
        ),
        acceptance=(
            "HTML responses include a framing restriction.",
            "An unapproved origin cannot frame the application in a browser test.",
            "Any allow-list is documented and minimal.",
        ),
        pitfalls=(
            "X-Frame-Options does not support an origin allow-list in every browser; CSP frame-ancestors is the modern control.",
            "Overly broad allow-lists recreate the clickjacking risk.",
        ),
        references=(OWASP_CLICKJACK, OWASP_CSP),
    ),
    "PY-CKI-001": GuideContent(
        summary=(
            "Add the HttpOnly attribute to cookies that do not need to be read by client-side JavaScript."
        ),
        why_it_matters=(
            "HttpOnly prevents JavaScript from reading the cookie. If an XSS flaw exists, the attacker "
            "cannot simply steal the session identifier through document.cookie."
        ),
        effort="Low",
        owner="Web application / backend engineer",
        prepare=(
            "Inventory every cookie and classify it as session, preference, CSRF token or analytics.",
            "Search frontend code for document.cookie or equivalent reads to find cookies that genuinely require JavaScript access.",
            "Check whether a frontend framework or library rewrites the cookie after login.",
        ),
        fix=(
            "Set HttpOnly on session and other server-only cookies at the point where they are issued.",
            "If a cookie must remain readable by JavaScript, document why and minimise its sensitivity and lifetime.",
            "Remove any client-side code that duplicates or rewrites a session cookie.",
        ),
        verify=(
            "Sign in and inspect Set-Cookie in the response and the browser cookie store.",
            "Confirm document.cookie in the browser console cannot see the protected session cookie.",
            "Exercise logout, session refresh and any multi-tab behaviour, then re-run the passive scan.",
        ),
        prevent=(
            "Centralise cookie creation in one helper or framework configuration.",
            "Add a test that asserts the attributes of every session cookie.",
        ),
        acceptance=(
            "All session cookies include HttpOnly.",
            "No frontend feature depends on reading a protected cookie.",
            "Authentication and logout still work after the change.",
        ),
        pitfalls=(
            "Adding HttpOnly to a cookie that JavaScript needs will silently break a feature.",
            "HttpOnly does not stop XSS from making authenticated requests; it only protects the cookie value.",
        ),
        references=(OWASP_SESSION,),
    ),
    "PY-CKI-002": GuideContent(
        summary=(
            "Serve the application over HTTPS and add the Secure attribute so cookies are never sent "
            "over plaintext HTTP."
        ),
        why_it_matters=(
            "Without Secure, a cookie can be transmitted over an HTTP request and observed by a network "
            "attacker. Over HTTPS it also prevents accidental leakage through an http:// link."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "Confirm HTTPS is available on every host and path that sets or receives the cookie.",
            "Decide how local development will work, because Secure cookies are not stored over plain HTTP by modern browsers.",
        ),
        fix=(
            "Set the Secure attribute on every cookie issued by the production application.",
            "Redirect plain HTTP requests to HTTPS before serving application content.",
            "Use a separate development configuration only for localhost, never as a production exception.",
        ),
        verify=(
            "Sign in over HTTPS and confirm Set-Cookie contains Secure.",
            "Confirm the cookie is not sent over an HTTP request to the same host.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Centralise cookie attributes and environment-specific settings.",
            "Add an automated check that production cookies always include Secure.",
        ),
        acceptance=(
            "Production cookies include Secure.",
            "Plain HTTP is redirected to HTTPS before application content is served.",
            "Development-only exceptions are documented and cannot reach production.",
        ),
        pitfalls=(
            "Adding Secure while parts of the site are still HTTP breaks those sessions.",
            "A CDN or reverse proxy may terminate TLS, so verify the header seen by the browser, not only the application.",
        ),
        references=(OWASP_SESSION, OWASP_TLS),
    ),
    "PY-CKI-003": GuideContent(
        summary=(
            "Set an explicit SameSite attribute so the browser applies a predictable policy to "
            "cross-site requests."
        ),
        why_it_matters=(
            "SameSite reduces the chance that a cookie is attached to a request initiated by another "
            "site, which is an important defence against cross-site request forgery."
        ),
        effort="Low",
        owner="Web application / backend engineer",
        prepare=(
            "Inventory cross-site flows: SSO callbacks, payment providers, embedded widgets and partner integrations.",
            "Choose Lax as the default, Strict for sensitive cookies, and None only for documented cross-site flows that require it.",
        ),
        fix=(
            "Add SameSite=Lax or SameSite=Strict to cookies at issuance.",
            "If SameSite=None is required, pair it with Secure and document the cross-site dependency.",
            "Do not rely on SameSite as the only CSRF control for state-changing operations.",
        ),
        verify=(
            "Confirm the attribute is present in Set-Cookie and in the browser cookie store.",
            "Test the SSO, payment and embedded flows end to end.",
            "Test a state-changing request from a different origin and confirm CSRF tokens or origin checks still apply.",
        ),
        prevent=(
            "Centralise cookie defaults and review SameSite=None exceptions during code review.",
            "Keep server-side CSRF protections independent of cookie policy.",
        ),
        acceptance=(
            "Every cookie has an explicit SameSite attribute.",
            "Documented cross-site flows still work.",
            "State-changing endpoints still enforce a CSRF defence.",
        ),
        pitfalls=(
            "SameSite=None without Secure is rejected by modern browsers.",
            "Changing to Strict can break users arriving from an external link; verify the login flow.",
        ),
        references=(OWASP_SESSION, OWASP_CSRF),
    ),
    "PY-TRN-001": GuideContent(
        summary=(
            "Move production traffic to HTTPS and redirect plaintext HTTP requests before any "
            "application content is served."
        ),
        why_it_matters=(
            "Plain HTTP exposes credentials, session cookies and page content to anyone on the network "
            "path. This is expected for the bundled local lab but not for a real deployment."
        ),
        effort="Medium",
        owner="Platform / infrastructure engineer",
        prepare=(
            "Obtain a valid certificate for every hostname that will be served.",
            "Identify hard-coded http:// URLs in application code, documentation and email templates.",
            "Confirm that health checks and internal service calls can use HTTPS or remain safely inside a trusted network.",
        ),
        fix=(
            "Terminate TLS at the edge or application and redirect all HTTP requests to the HTTPS origin.",
            "Replace hard-coded http:// links with relative URLs or https:// URLs.",
            "Enable HSTS once HTTPS is confirmed on every covered host.",
        ),
        verify=(
            "Request the site over HTTP and confirm a redirect to HTTPS occurs before content is served.",
            "Check that the certificate chain is valid and not expired.",
            "Confirm mixed-content warnings are absent from the browser console, then re-run the passive scan.",
        ),
        prevent=(
            "Add certificate-expiry monitoring and an HTTPS-only deployment check.",
            "Document the local-lab exception so it cannot be mistaken for a production configuration.",
        ),
        acceptance=(
            "Production requests are served over HTTPS.",
            "Plain HTTP redirects to HTTPS.",
            "No active mixed-content warnings remain.",
        ),
        pitfalls=(
            "Redirecting after sensitive content has already been served does not protect that response.",
            "For the bundled lab, enabling this finding is expected; do not treat the lab HTTP origin as a production defect.",
        ),
        references=(OWASP_TLS,),
    ),
    "PY-INF-001": GuideContent(
        summary=(
            "Remove or generalise the Server response header so it does not disclose a product version."
        ),
        why_it_matters=(
            "Version banners help an attacker match the deployment to known vulnerabilities. They are "
            "not a vulnerability by themselves, but they reduce the effort needed to choose an exploit."
        ),
        effort="Low",
        owner="Platform / infrastructure engineer",
        prepare=(
            "Identify which layer adds the header: application server, reverse proxy, CDN or framework.",
            "Note the current value so you can confirm the change without recording secrets.",
        ),
        fix=(
            "Configure the server or proxy to omit the header or return a generic product name without a version.",
            "Remove framework-specific version headers at the same layer.",
            "Confirm no health check, monitoring agent or partner depends on the exact banner.",
        ),
        verify=(
            "Request a representative response and inspect headers with curl -I.",
            "Confirm no version number remains in Server or equivalent headers.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Bake the header policy into the base image or edge configuration.",
            "Include header inspection in deployment smoke tests.",
        ),
        acceptance=(
            "No response advertises a precise server version.",
            "Monitoring and health checks still function.",
        ),
        pitfalls=(
            "Removing the header at the application but leaving the proxy untouched does not fix the response.",
            "A generic banner is still a fingerprint; the goal is to remove version detail, not to guarantee anonymity.",
        ),
        references=(OWASP_HEADERS, OWASP_ERRORS),
    ),
    "PY-INF-002": GuideContent(
        summary=(
            "Remove technology-fingerprinting headers such as X-Powered-By and framework version headers."
        ),
        why_it_matters=(
            "These headers tell an attacker which framework and runtime are in use, which narrows the "
            "search for known issues. They are not a vulnerability on their own."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "Inventory the headers returned by the application, reverse proxy and CDN.",
            "Identify which framework setting or middleware adds each one.",
        ),
        fix=(
            "Disable the framework option that emits X-Powered-By or equivalent headers.",
            "Remove version headers at the reverse proxy or CDN if the application cannot suppress them.",
            "Check error pages and static responses as well as the landing page.",
        ),
        verify=(
            "Inspect headers for HTML, API, error and static responses.",
            "Confirm no framework or runtime version remains.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Set the suppression in the framework bootstrap or shared proxy configuration.",
            "Add a header regression check to the deployment pipeline.",
        ),
        acceptance=(
            "No tested response exposes a framework or runtime version.",
            "Error responses also avoid technology detail.",
        ),
        pitfalls=(
            "Only checking the landing page can miss headers added on API or error responses.",
            "The framework's debug mode may reintroduce detail through other headers.",
        ),
        references=(OWASP_HEADERS,),
    ),
    "PY-CAC-001": GuideContent(
        summary=(
            "Send an explicit Cache-Control policy on authenticated, personalised or otherwise "
            "sensitive responses."
        ),
        why_it_matters=(
            "Without an explicit policy, a shared cache or the browser history may retain data that "
            "should not be stored. This observation does not prove that data was exposed."
        ),
        effort="Low",
        owner="Web application / API engineer",
        prepare=(
            "Identify which endpoints return personal, authenticated or otherwise sensitive data.",
            "Check whether a CDN, reverse proxy or service worker caches responses independently of the application.",
        ),
        fix=(
            "Add Cache-Control: no-store (and private where appropriate) to sensitive responses.",
            "Keep cacheable public assets explicitly marked with a suitable max-age so they are not affected.",
            "Ensure a shared cache does not ignore the origin policy.",
        ),
        verify=(
            "Inspect response headers for a sensitive endpoint while signed in and signed out.",
            "Confirm the CDN or proxy does not serve one user's response to another.",
            "Re-run the passive scan and confirm the finding is cleared or remains a documented low-risk observation.",
        ),
        prevent=(
            "Apply a default no-store policy to authenticated API routes and opt in to caching explicitly.",
            "Add cache-header tests for sensitive endpoints.",
        ),
        acceptance=(
            "Sensitive responses include an explicit no-store or private cache policy.",
            "Public assets remain cacheable as intended.",
            "A shared cache does not retain authenticated content.",
        ),
        pitfalls=(
            "Applying no-store to everything removes legitimate performance benefits.",
            "A CDN may override origin headers; verify the browser-visible response.",
        ),
        references=(OWASP_SESSION, OWASP_HEADERS),
    ),
    "PY-ERR-001": GuideContent(
        summary=(
            "Investigate the endpoint that returned a 5xx response to a benign request, then make the "
            "error path return a controlled response."
        ),
        why_it_matters=(
            "A 5xx on a harmless request can indicate an unhandled input path, a dependency failure or "
            "an unstable deployment. It is not by itself proof of an exploitable vulnerability."
        ),
        effort="Medium",
        owner="Application on-call / backend engineer",
        prepare=(
            "Find the matching request in application and proxy logs using the endpoint and timestamp.",
            "Check recent deployments, dependency health and error-tracking reports for the same time window.",
            "Reproduce the benign request in a test environment; do not send attack payloads.",
        ),
        fix=(
            "Fix the underlying exception or dependency failure.",
            "Add a global error handler that returns a generic message without stack traces or internal identifiers.",
            "Add timeouts, retries and circuit breakers where an unstable dependency caused the failure.",
        ),
        verify=(
            "Repeat the benign request and confirm it no longer returns 5xx.",
            "Confirm the error page contains no internal detail if the failure is deliberately simulated.",
            "Re-run the passive scan and confirm the finding is cleared.",
        ),
        prevent=(
            "Alert on 5xx rate and add a synthetic check for the endpoint.",
            "Include error-path tests for malformed but harmless input.",
        ),
        acceptance=(
            "The benign request no longer returns a 5xx response.",
            "Unexpected errors produce a generic response without internal detail.",
            "An alert or synthetic check covers the endpoint.",
        ),
        pitfalls=(
            "Suppressing the error without fixing the cause hides an availability problem.",
            "A generic error page must still preserve the correct HTTP status code.",
        ),
        references=(OWASP_ERRORS,),
    ),
    "PY-ERR-002": GuideContent(
        summary=(
            "Disable debug mode in deployed environments and return a generic error page without stack "
            "traces or framework internals."
        ),
        why_it_matters=(
            "Stack traces and debug pages reveal file paths, library versions, database details and code "
            "structure. The scanner's match is heuristic and must be confirmed before treating it as a leak."
        ),
        effort="Medium",
        owner="Web application / platform engineer",
        prepare=(
            "Review the finding evidence and confirm whether it is a genuine debug page or a false positive.",
            "Check application, framework, reverse proxy and container settings for debug flags.",
        ),
        fix=(
            "Turn off debug mode and verbose error output in the deployed configuration.",
            "Add a custom error handler that logs detail server-side but returns a generic page to clients.",
            "Ensure the reverse proxy does not add its own verbose error pages.",
        ),
        verify=(
            "Trigger a harmless 404 and a controlled error in a test environment and inspect the response body.",
            "Confirm internal paths, queries and stack frames are absent.",
            "Re-run the passive scan and confirm the finding is cleared or documented as a false positive.",
        ),
        prevent=(
            "Make production debug mode fail closed in configuration validation.",
            "Add an error-response test that asserts internal markers are absent.",
        ),
        acceptance=(
            "Deployed responses contain no stack trace, debug output or internal path.",
            "Errors are still logged with enough detail for operators.",
            "The finding is confirmed or dismissed with a recorded reason.",
        ),
        pitfalls=(
            "Debug mode may be enabled by an environment variable that differs between deployments.",
            "Heuristic matches can be false positives; verify before changing code.",
        ),
        references=(OWASP_ERRORS,),
    ),
}


CATEGORY_GUIDES: dict[str, GuideContent] = {
    "security headers": GuideContent(
        summary=(
            "Review the response headers for this endpoint and apply the missing defence-in-depth "
            "header centrally."
        ),
        why_it_matters=(
            "Security headers reduce the impact of other flaws, but they do not replace input handling, "
            "authentication or authorisation controls."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "Identify which security headers the response currently sends and which layer sets them.",
            "Decide the intended policy for this application rather than copying a generic header set.",
        ),
        fix=(
            "Add the missing header in shared middleware, proxy or CDN configuration.",
            "Avoid unsafe values that make the header decorative, such as overly broad allow-lists.",
        ),
        verify=(
            "Inspect the browser-visible response headers for a representative page.",
            "Confirm the application still works, then re-run the passive scan.",
        ),
        prevent=(
            "Keep one shared header policy and test it after each deployment.",
        ),
        acceptance=(
            "The intended header is present on every relevant response.",
            "No user journey regressed after the change.",
        ),
        pitfalls=(
            "Setting a header only on the landing page leaves other routes unprotected.",
            "A proxy can overwrite or duplicate headers set by the application.",
        ),
        references=(OWASP_HEADERS,),
    ),
    "cross-site request forgery": GuideContent(
        summary=(
            "Protect state-changing requests with a server-side anti-CSRF control and confirm cookie "
            "attributes are appropriate."
        ),
        why_it_matters=(
            "CSRF tricks a signed-in user's browser into sending a request the user did not intend. "
            "SameSite cookies help, but they are not a complete defence for every flow."
        ),
        effort="Medium",
        owner="Web application / backend engineer",
        prepare=(
            "List state-changing endpoints and the authentication mechanism each uses.",
            "Confirm whether the framework already has CSRF protection that is disabled or bypassed.",
            "Inventory cross-site flows that legitimately post to the application.",
        ),
        fix=(
            "Require a per-session or per-request anti-CSRF token on state-changing requests.",
            "Validate Origin/Referer as an additional check where the framework supports it.",
            "Set SameSite=Lax or Strict on session cookies and review any None exception.",
        ),
        verify=(
            "Submit a valid request with the token and confirm it succeeds.",
            "Submit the same request without or with a wrong token and confirm it is rejected.",
            "Test the documented cross-site flows, then re-run the passive scan.",
        ),
        prevent=(
            "Enable framework CSRF middleware by default for new routes.",
            "Add tests that assert state-changing endpoints reject missing tokens.",
        ),
        acceptance=(
            "State-changing endpoints reject requests without a valid anti-CSRF token.",
            "Legitimate cross-site flows continue to work.",
            "Session cookie attributes are consistent with the chosen policy.",
        ),
        pitfalls=(
            "SameSite alone can be insufficient for some browser and deployment combinations.",
            "Tokens stored in a cookie without server-side validation do not provide protection.",
        ),
        references=(OWASP_CSRF, OWASP_SESSION),
    ),
    "transport security": GuideContent(
        summary=(
            "Confirm that this endpoint is served over HTTPS with a valid certificate and a consistent "
            "TLS configuration."
        ),
        why_it_matters=(
            "Weak or missing transport encryption exposes credentials, cookies and content to network "
            "attackers."
        ),
        effort="Medium",
        owner="Platform / infrastructure engineer",
        prepare=(
            "Confirm the certificate chain, hostname coverage and expiry for the endpoint.",
            "Check the TLS termination point and whether plain HTTP is still reachable.",
        ),
        fix=(
            "Serve the endpoint over HTTPS and redirect plain HTTP before content is served.",
            "Disable obsolete protocol versions and weak cipher suites at the edge.",
            "Enable HSTS after HTTPS is confirmed across the covered hosts.",
        ),
        verify=(
            "Test the endpoint with an external TLS configuration checker and a browser.",
            "Confirm HTTP redirects to HTTPS and no mixed-content warnings remain.",
            "Re-run the passive scan.",
        ),
        prevent=(
            "Monitor certificate expiry and pin the TLS policy in shared infrastructure.",
        ),
        acceptance=(
            "The endpoint is reachable over valid HTTPS.",
            "Plain HTTP redirects to HTTPS.",
            "Obsolete protocols and weak ciphers are disabled.",
        ),
        pitfalls=(
            "TLS terminated at a proxy may hide a plaintext hop between proxy and application.",
            "HSTS preload is difficult to reverse; verify every subdomain first.",
        ),
        references=(OWASP_TLS,),
    ),
    "information disclosure": GuideContent(
        summary=(
            "Reduce the implementation detail exposed by this endpoint without hiding information "
            "needed by legitimate users."
        ),
        why_it_matters=(
            "Version banners, verbose errors and internal paths help an attacker plan an attack. They "
            "are usually supporting weaknesses rather than direct exploits."
        ),
        effort="Low",
        owner="Web application / platform engineer",
        prepare=(
            "Identify what the response discloses and which layer adds it.",
            "Confirm whether the detail is required by a legitimate client or monitoring system.",
        ),
        fix=(
            "Remove or generalise version, framework and internal-path detail in headers and error pages.",
            "Disable debug output in deployed environments.",
        ),
        verify=(
            "Inspect normal, error and API responses for the disclosed detail.",
            "Confirm legitimate clients still work, then re-run the passive scan.",
        ),
        prevent=(
            "Use shared error handling and header policy across environments.",
        ),
        acceptance=(
            "Unnecessary implementation detail is removed from tested responses.",
            "Error responses remain usable without exposing internals.",
        ),
        pitfalls=(
            "Removing too much detail can make support and monitoring harder; keep detail in server logs.",
            "Different layers may each add disclosure.",
        ),
        references=(OWASP_ERRORS, OWASP_HEADERS),
    ),
    "cross-site scripting": GuideContent(
        summary=(
            "Treat this as a potential output-encoding or injection issue until a human confirms it: "
            "identify the reflected or stored input and apply context-appropriate encoding."
        ),
        why_it_matters=(
            "If script can execute in another user's session, it can act with that user's privileges. "
            "The scanner alert must be verified; it is not proof of exploitability."
        ),
        effort="High",
        owner="Web application / backend engineer with security review",
        prepare=(
            "Reproduce the alert only in an authorised test environment and identify the exact input and output context.",
            "Determine whether the data is reflected, stored or introduced by client-side code.",
            "Review the framework's auto-escaping behaviour and any place it is bypassed.",
        ),
        fix=(
            "Apply context-appropriate output encoding (HTML, attribute, JavaScript, URL, CSS).",
            "Validate and normalise input on the server without relying on client-side checks.",
            "Use a vetted templating system and remove unsafe raw-HTML sinks or dangerous DOM APIs.",
        ),
        verify=(
            "Add regression tests that render the affected context with hostile characters and confirm they are encoded.",
            "Manually confirm the alert is resolved in the authorised environment.",
            "Re-run the passive scan and record the human decision.",
        ),
        prevent=(
            "Adopt a secure templating default, a Content-Security-Policy and code review for raw-HTML sinks.",
        ),
        acceptance=(
            "The input is encoded for its output context.",
            "Regression tests cover the affected route.",
            "A human has confirmed the alert is resolved or a false positive.",
        ),
        pitfalls=(
            "Encoding for the wrong context is not sufficient.",
            "Client-side filtering can be bypassed and is not a substitute for server-side encoding.",
        ),
        references=(OWASP_XSS, OWASP_CSP),
    ),
    "sql injection": GuideContent(
        summary=(
            "Replace string-built SQL with parameterised queries and verify the affected data path in "
            "an authorised test environment."
        ),
        why_it_matters=(
            "SQL injection can expose or modify data and may affect the whole database. Treat the alert "
            "as high priority until a human confirms or dismisses it."
        ),
        effort="High",
        owner="Backend engineer with security review",
        prepare=(
            "Locate every query that uses the affected parameter.",
            "Confirm how the data-access layer handles parameters and whether any raw query escape hatch is used.",
            "Plan a test that uses benign characters rather than destructive payloads.",
        ),
        fix=(
            "Use parameterised queries or a vetted ORM for every value.",
            "Remove dynamic SQL construction; use allow-lists for identifiers that cannot be parameterised.",
            "Apply least-privilege database accounts and avoid detailed database errors in responses.",
        ),
        verify=(
            "Run the affected feature with normal and edge-case input and confirm behaviour is correct.",
            "Confirm the query uses parameters in logs or code review.",
            "Re-run the passive scan and record the human decision.",
        ),
        prevent=(
            "Enforce parameterised queries in the data-access layer and review raw SQL as a security change.",
        ),
        acceptance=(
            "The affected query uses parameter binding for all user-controlled values.",
            "Database errors do not reach the client.",
            "A human has confirmed the behaviour.",
        ),
        pitfalls=(
            "Escaping quotes manually is error-prone; use parameter binding.",
            "Identifiers and sort directions cannot always be parameterised; use allow-lists.",
        ),
        references=(OWASP_SQLI, OWASP_INPUT),
    ),
    "path traversal": GuideContent(
        summary=(
            "Constrain file access to an intended directory and reject path components that escape it."
        ),
        why_it_matters=(
            "Path traversal can expose configuration, source code or other files outside the intended "
            "directory. The alert needs human confirmation."
        ),
        effort="Medium",
        owner="Backend engineer",
        prepare=(
            "Identify how the path parameter is used and which directory it should be limited to.",
            "Check for decoding performed more than once, which can bypass simple filters.",
        ),
        fix=(
            "Resolve the requested path against a fixed base directory and reject the result if it escapes.",
            "Use an allow-list of permitted files or opaque identifiers instead of user-supplied paths.",
            "Do not rely on string replacement of '../' alone.",
        ),
        verify=(
            "Test normal, encoded and nested traversal attempts in an authorised environment and confirm they are rejected.",
            "Confirm legitimate file access still works.",
            "Re-run the passive scan and record the human decision.",
        ),
        prevent=(
            "Centralise safe file-resolution helpers and review file APIs.",
        ),
        acceptance=(
            "The resolved path always stays inside the intended directory.",
            "Traversal attempts are rejected without leaking server paths.",
            "A human has confirmed the result.",
        ),
        pitfalls=(
            "Different layers may decode the path at different times.",
            "Absolute paths, symlinks and null bytes are common bypasses.",
        ),
        references=(OWASP_FILE, OWASP_INPUT),
    ),
    "remote os command execution": GuideContent(
        summary=(
            "Remove shell invocation from user-controlled data and use a fixed executable with "
            "separate arguments."
        ),
        why_it_matters=(
            "Command injection can lead to full host compromise. Treat the alert as critical until a "
            "human confirms or dismisses it in an authorised environment."
        ),
        effort="High",
        owner="Backend engineer with security review",
        prepare=(
            "Locate the code path that reaches a shell or process launcher.",
            "Identify whether a library or avoidable feature can replace the shell command entirely.",
        ),
        fix=(
            "Avoid shell=True or equivalent; pass an argument list to a fixed executable.",
            "Allow-list accepted values and reject shell metacharacters.",
            "Run the service with the least privilege and isolate it from sensitive data.",
        ),
        verify=(
            "Test normal input and harmless metacharacter input in an authorised environment.",
            "Confirm the command is not interpreted by a shell.",
            "Re-run the passive scan and record the human decision.",
        ),
        prevent=(
            "Ban shell invocation in code review and provide a safe process wrapper.",
        ),
        acceptance=(
            "No user-controlled data reaches a shell.",
            "Arguments are passed as a list to a fixed executable.",
            "A human has confirmed the result.",
        ),
        pitfalls=(
            "Filtering metacharacters is fragile; removing the shell is the reliable fix.",
            "Second-order injection through stored data is easy to miss.",
        ),
        references=(OWASP_INPUT, OWASP_ACCESS),
    ),
    "vulnerable js library": GuideContent(
        summary=(
            "Identify the affected library and version, then upgrade, replace or isolate it and verify "
            "the deployed asset."
        ),
        why_it_matters=(
            "Known-vulnerable client libraries can expose users to script execution or data theft. The "
            "alert is only useful once the deployed version is confirmed."
        ),
        effort="Medium",
        owner="Frontend engineer",
        prepare=(
            "Confirm the library and version actually served by the application, not only the version in a lock file.",
            "Read the advisory for affected ranges and required configuration.",
        ),
        fix=(
            "Upgrade to a fixed version, or replace the library if it is unmaintained.",
            "Rebuild and redeploy the bundle so the new asset is served with a new cache key.",
        ),
        verify=(
            "Inspect the deployed JavaScript or source map to confirm the fixed version.",
            "Exercise the affected feature in a browser.",
            "Re-run the passive scan and record the human decision.",
        ),
        prevent=(
            "Add dependency scanning and a routine upgrade cadence to the build pipeline.",
        ),
        acceptance=(
            "The deployed asset no longer contains the affected version.",
            "The feature that uses the library still works.",
            "A human has confirmed the version.",
        ),
        pitfalls=(
            "Updating package.json without rebuilding can leave the old bundle deployed.",
            "A CDN or service worker may serve a cached old asset.",
        ),
        references=(OWASP_DEPENDENCIES,),
    ),
    "other": GuideContent(
        summary=(
            "Review the scanner alert, reproduce it only in an authorised environment, and decide "
            "whether it is a real weakness before changing code."
        ),
        why_it_matters=(
            "ZAP groups some alerts under 'Other'. The category alone does not establish impact or "
            "exploitability, so human verification is required."
        ),
        effort="Medium",
        owner="Application owner with security review",
        prepare=(
            "Read the alert description and evidence, then locate the affected endpoint and component.",
            "Check whether the alert is informational, a configuration observation or a potential vulnerability.",
            "Plan a benign reproduction in a test environment you are authorised to use.",
        ),
        fix=(
            "Apply the control appropriate to the confirmed issue; do not change code based only on the category.",
            "If the alert is a false positive, record the reason in the human review.",
        ),
        verify=(
            "Reproduce the original observation after the change, then re-run the passive scan.",
            "Record the human decision and any residual risk.",
        ),
        prevent=(
            "Add a regression test for the confirmed issue and review similar endpoints.",
        ),
        acceptance=(
            "The alert is either resolved or documented as a false positive with a reason.",
            "The affected functionality still works.",
            "A human has recorded the decision.",
        ),
        pitfalls=(
            "Changing code without reproducing the alert can introduce regressions without improving security.",
            "An absent alert after a passive scan is not proof that the issue is gone.",
        ),
        references=(OWASP_INPUT,),
    ),
}

CATEGORY_ALIASES: dict[str, str] = {
    "security header": "security headers",
    "http security headers": "security headers",
    "csrf": "cross-site request forgery",
    "cross site request forgery": "cross-site request forgery",
    "xsrf": "cross-site request forgery",
    "transport": "transport security",
    "tls": "transport security",
    "ssl": "transport security",
    "information leak": "information disclosure",
    "information leakage": "information disclosure",
    "fingerprinting": "information disclosure",
    "xss": "cross-site scripting",
    "cross site scripting": "cross-site scripting",
    "sqli": "sql injection",
    "sql-injection": "sql injection",
    "directory traversal": "path traversal",
    "path traversal": "path traversal",
    "remote command execution": "remote os command execution",
    "os command injection": "remote os command execution",
    "command injection": "remote os command execution",
    "vulnerable javascript library": "vulnerable js library",
    "vulnerable js libraries": "vulnerable js library",
    "vulnerable component": "vulnerable js library",
    "miscellaneous": "other",
    "unknown": "other",
}


GENERIC_GUIDE = GuideContent(
    summary=(
        "Treat this as a lead, not a confirmed vulnerability: verify the scanner observation in an "
        "authorised environment, then apply the control that matches the confirmed cause."
    ),
    why_it_matters=(
        "A passive scanner can surface configuration gaps and potential weaknesses, but it cannot "
        "establish exploitability. Acting on an unverified alert can waste effort or break features."
    ),
    effort="Medium",
    owner="Application owner with security review",
    prepare=(
        "Read the finding description and evidence and locate the affected endpoint, component and owner.",
        "Decide whether the observation is a configuration gap, a code issue or a false positive.",
        "Plan a benign test in an environment you are authorised to use; do not send attack payloads.",
    ),
    fix=(
        "Apply the control appropriate to the confirmed cause, using the scanner's remediation text as a starting point.",
        "Keep the change minimal and documented so it can be reviewed and reverted.",
    ),
    verify=(
        "Reproduce the original observation after the change, then re-run the passive scan.",
        "Record the human decision and any residual risk in the finding review.",
    ),
    prevent=(
        "Add a regression test or configuration check for the confirmed issue and review similar endpoints.",
    ),
    acceptance=(
        "The observation is resolved or recorded as a false positive with a reason.",
        "Affected functionality still works.",
        "A human has recorded the review decision.",
    ),
    pitfalls=(
        "Do not claim the issue is fixed without re-testing.",
        "Do not treat the absence of an alert as proof that the weakness is gone.",
    ),
    references=(OWASP_INPUT,),
)


def _canonical_category(category: str) -> str | None:
    key = category.strip().lower()
    if key in CATEGORY_GUIDES:
        return key
    return CATEGORY_ALIASES.get(key)


def _phases(content: GuideContent) -> list[ResolutionPhase]:
    return [
        ResolutionPhase(
            phase="1. Prepare",
            title="Understand the observation and plan a safe change",
            actions=list(content.prepare),
        ),
        ResolutionPhase(
            phase="2. Fix",
            title="Apply the control at the right layer",
            actions=list(content.fix),
        ),
        ResolutionPhase(
            phase="3. Verify",
            title="Confirm the change in an authorised environment",
            actions=list(content.verify),
        ),
        ResolutionPhase(
            phase="4. Prevent",
            title="Stop the issue from returning",
            actions=list(content.prevent),
        ),
    ]


def build_resolution_guide(finding: Any) -> ResolutionGuide:
    """Build a deterministic roadmap for a finding-like object.

    Only rule, category and basic metadata are read. Response evidence, attack
    strings and free-text AI output are deliberately ignored.
    """

    rule_id = str(getattr(finding, "rule_id", "") or "")
    category = str(getattr(finding, "category", "") or "")
    source = str(getattr(finding, "source", "") or "")

    content: GuideContent
    generated_from: str
    canonical = _canonical_category(category) if source != "python" else None

    if rule_id in RULE_GUIDES:
        content = RULE_GUIDES[rule_id]
        generated_from = "rule"
    elif canonical:
        content = CATEGORY_GUIDES[canonical]
        generated_from = "category"
    else:
        content = GENERIC_GUIDE
        generated_from = "generic"

    quick_hints = list(
        dict.fromkeys(
            [
                content.prepare[0] if content.prepare else "",
                content.fix[0] if content.fix else "",
                content.verify[0] if content.verify else "",
            ]
        )
    )
    quick_hints = [hint for hint in quick_hints if hint]

    references = [ResolutionReference(title=title, url=url) for title, url in content.references]
    checklist = list(content.acceptance)

    return ResolutionGuide(
        finding_id=str(getattr(finding, "id", "") or ""),
        rule_id=rule_id,
        title=str(getattr(finding, "title", "") or ""),
        category=category,
        source=source,
        severity=str(getattr(finding, "severity", "") or ""),
        confidence=getattr(finding, "confidence", None),
        generated_from=generated_from,
        summary=content.summary,
        why_it_matters=content.why_it_matters,
        effort=content.effort,
        owner=content.owner,
        quick_hints=quick_hints,
        phases=_phases(content),
        acceptance_criteria=list(content.acceptance),
        verification_steps=list(content.verify),
        pitfalls=list(content.pitfalls),
        references=references,
        checklist=checklist,
        notice=NOTICE,
    )
