"""Passive reconnaissance and attack-surface discovery.

This module only issues bounded ``GET`` requests to URLs that pass the same
scope guard as the rest of the scanner. It never submits forms, never sends
credentials and never follows redirects. Everything it discovers is evidence
for the report; it is not a vulnerability claim.

The crawler is deliberately small and deterministic so the behaviour can be
tested without a network and the results can be explained:

* BFS from the authorised seed URL, capped by pages and resources;
* HTML parsing with the standard library (links, forms, parameters, scripts);
* well-known passive files (robots.txt, sitemap.xml, OpenAPI/Swagger);
* technology fingerprints with explicit confidence and evidence.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable, Iterable
from urllib.parse import parse_qs, urljoin, urlparse, urlsplit

from ..config import Settings
from .custom_checks import HttpResponse, http_get
from .scope_guard import ApprovedTarget, ScopeViolation, path_in_scope, validate_scan_url

MAX_PAGES_DEFAULT = 10
MAX_RESOURCES_DEFAULT = 300
MAX_BODY_CHARS = 512_000

# Paths that are commonly administrative or otherwise worth highlighting.
SENSITIVE_SEGMENTS = {
    "admin",
    "administrator",
    "manage",
    "management",
    "internal",
    "config",
    "configuration",
    "debug",
    "backup",
    "backups",
    "private",
    "secret",
    "secrets",
    "billing",
    "account",
    "accounts",
    "user",
    "users",
    "login",
    "signin",
    "logout",
    "register",
    "password",
    "reset",
    "api",
    "graphql",
    "swagger",
    "openapi",
    "metrics",
    "actuator",
    "console",
    "phpmyadmin",
    "wp-admin",
}

AUTH_PATH_HINTS = ("login", "signin", "auth", "session", "oauth", "sso", "register")

# Well-known discovery files, checked only when they are inside the path scope.
WELL_KNOWN_FILES = (
    "robots.txt",
    "sitemap.xml",
    "openapi.json",
    "swagger.json",
    "api-docs",
    "v3/api-docs",
    "swagger/v1/swagger.json",
)

# Deep-profile endpoint discovery. This is a short, curated list of conventional
# entry points, not a brute-force wordlist: every request is a single GET, the
# list is capped by DEEP_DISCOVERY_PATHS and nothing is submitted.
DISCOVERY_PATHS = (
    "api",
    "api/v1",
    "api/v2",
    "api/docs",
    "graphql",
    "health",
    "healthz",
    "status",
    "version",
    "login",
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    "sitemap_index.xml",
    "graphql/schema.json",
)

SCRIPT_URL_PATTERNS = (
    re.compile(r"""fetch\(\s*["'`]([^"'`]{1,400})["'`]""", re.IGNORECASE),
    re.compile(r"""axios\.(?:get|post|put|patch|delete)\(\s*["'`]([^"'`]{1,400})["'`]""", re.IGNORECASE),
    re.compile(r"""\.open\(\s*["'`](?:GET|POST|PUT|PATCH|DELETE)["'`]\s*,\s*["'`]([^"'`]{1,400})["'`]""", re.IGNORECASE),
    re.compile(r"""["'`](/(?:api|rest|graphql|v\d+|assets|static|admin)[^"'`\s]{0,300})["'`]""", re.IGNORECASE),
)


@dataclass
class TechFingerprint:
    name: str
    category: str
    confidence: float
    evidence: str

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "confidence": round(self.confidence, 2),
            "evidence": self.evidence[:240],
        }


@dataclass
class Resource:
    url: str
    method: str = "GET"
    kind: str = "endpoint"
    source: str = "html"
    status_code: int | None = None
    content_type: str | None = None
    auth_required: bool = False
    sensitive: bool = False
    tested: bool = False
    parameters: list[str] = field(default_factory=list)
    notes: str | None = None

    def to_row(self) -> dict:
        return {
            "url": self.url,
            "method": self.method,
            "kind": self.kind,
            "source": self.source,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "auth_required": self.auth_required,
            "sensitive": self.sensitive,
            "tested": self.tested,
            "parameters": sorted(set(self.parameters)),
            "notes": self.notes,
        }


@dataclass
class ReconResult:
    resources: list[Resource] = field(default_factory=list)
    technologies: list[TechFingerprint] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    pages_fetched: int = 0

    def summary(self) -> dict:
        kinds: dict[str, int] = {}
        methods: dict[str, int] = {}
        parameters: set[str] = set()
        for resource in self.resources:
            kinds[resource.kind] = kinds.get(resource.kind, 0) + 1
            methods[resource.method] = methods.get(resource.method, 0) + 1
            parameters.update(resource.parameters)
        return {
            "total_endpoints": sum(1 for item in self.resources if item.kind != "script"),
            "total_resources": len(self.resources),
            "total_forms": kinds.get("form", 0),
            "total_parameters": len(parameters),
            "api_endpoints": kinds.get("api", 0) + kinds.get("graphql", 0),
            "auth_required": sum(1 for item in self.resources if item.auth_required),
            "sensitive": sum(1 for item in self.resources if item.sensitive),
            "tested": sum(1 for item in self.resources if item.tested),
            "untested": sum(1 for item in self.resources if not item.tested),
            "pages_fetched": self.pages_fetched,
            "kinds": kinds,
            "methods": methods,
            "technologies": len(self.technologies),
        }


class _PageParser(HTMLParser):
    """Small HTML collector: links, forms, inputs, scripts and generators."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.generator: str | None = None
        self.inline_scripts: list[str] = []
        self._current_form: dict | None = None
        self._in_script = False
        self._script_buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag in {"a", "area", "iframe"} and values.get("href", "").strip():
            self.links.append(values["href"].strip())
        elif tag == "iframe" and values.get("src", "").strip():
            self.links.append(values["src"].strip())
        elif tag == "link" and values.get("href", "").strip():
            rel = values.get("rel", "").lower()
            if "stylesheet" in rel or "icon" in rel or "manifest" in rel:
                self.links.append(values["href"].strip())
        elif tag == "script":
            if values.get("src", "").strip():
                self.scripts.append(values["src"].strip())
            else:
                self._in_script = True
                self._script_buffer = []
        elif tag == "form":
            self._current_form = {
                "action": values.get("action", "") or "",
                "method": (values.get("method", "GET") or "GET").upper(),
                "inputs": [],
            }
        elif tag in {"input", "select", "textarea"} and self._current_form is not None:
            name = values.get("name", "").strip()
            if name:
                self._current_form["inputs"].append(name)
        elif tag == "meta" and values.get("name", "").lower() == "generator":
            self.generator = values.get("content", "").strip() or None

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            self._in_script = False
            self.inline_scripts.append("".join(self._script_buffer))
        elif tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buffer.append(data)


def _header(headers: dict[str, str], name: str) -> str:
    lowered = {key.lower(): value for key, value in headers.items()}
    return str(lowered.get(name.lower(), "") or "")


def _cookie_names(headers: dict[str, str]) -> str:
    return _header(headers, "set-cookie").lower()


def fingerprint(
    url: str,
    status_code: int,
    headers: dict[str, str],
    body: str,
    generator: str | None = None,
) -> list[TechFingerprint]:
    """Return technology fingerprints with explicit evidence and confidence."""
    found: dict[str, TechFingerprint] = {}
    server = _header(headers, "server")
    powered = _header(headers, "x-powered-by")
    generator_text = (generator or "").strip()
    cookies = _cookie_names(headers)
    lowered = body[:200_000].lower()

    def add(name: str, category: str, confidence: float, evidence: str) -> None:
        current = found.get(name)
        if current is None or confidence > current.confidence:
            found[name] = TechFingerprint(name, category, confidence, evidence)

    if server:
        lowered_server = server.lower()
        for name in ("nginx", "apache", "microsoft-iis", "cloudflare", "litespeed", "caddy", "gunicorn", "uvicorn", "werkzeug"):
            if name in lowered_server:
                add(name.title().replace("-", " "), "Web server", 0.9, f"Server: {server[:120]}")
        if "express" in lowered_server:
            add("Express", "Framework", 0.7, f"Server: {server[:120]}")

    if powered:
        lowered_powered = powered.lower()
        if "php" in lowered_powered:
            add("PHP", "Language", 0.95, f"X-Powered-By: {powered[:120]}")
        if "asp.net" in lowered_powered:
            add("ASP.NET", "Framework", 0.95, f"X-Powered-By: {powered[:120]}")
        if "express" in lowered_powered:
            add("Express", "Framework", 0.9, f"X-Powered-By: {powered[:120]}")
        if "next.js" in lowered_powered:
            add("Next.js", "Framework", 0.9, f"X-Powered-By: {powered[:120]}")

    if "phpsessid" in cookies:
        add("PHP", "Language", 0.85, "Set-Cookie: PHPSESSID")
    if "jsessionid" in cookies:
        add("Java", "Language", 0.85, "Set-Cookie: JSESSIONID")
    if "asp.net_sessionid" in cookies or "aspnetcore" in cookies:
        add("ASP.NET", "Framework", 0.9, "ASP.NET session cookie")
    if "laravel_session" in cookies or "xsrf-token" in cookies:
        add("Laravel", "Framework", 0.9, "Laravel session/XSRF cookie")
    if "csrftoken" in cookies and "django" in lowered:
        add("Django", "Framework", 0.9, "Django CSRF cookie and csrfmiddlewaretoken")
    if "connect.sid" in cookies:
        add("Express", "Framework", 0.9, "Set-Cookie: connect.sid")
    if "_next" in cookies or "__next_data__" in lowered:
        add("Next.js", "Framework", 0.9, "Next.js data/cookie artefact")

    if "wp-content" in lowered or "wp-includes" in lowered or "wordpress" in generator_text.lower():
        add("WordPress", "CMS", 0.9, "WordPress asset paths or generator")
    if "drupal" in generator_text.lower() or "x-drupal-cache" in {key.lower() for key in headers}:
        add("Drupal", "CMS", 0.9, "Drupal generator/header")
    if "joomla" in generator_text.lower():
        add("Joomla", "CMS", 0.9, f"Generator: {generator_text[:120]}")
    if "shopify" in lowered or "cdn.shopify.com" in lowered:
        add("Shopify", "CMS", 0.8, "Shopify asset host")

    if "__next_data__" in lowered or "/_next/static/" in lowered:
        add("Next.js", "Framework", 0.95, "Next.js runtime artefacts")
    if any(marker in lowered for marker in ("<app-root", "<router-outlet", "ng-version", "ng-app", "angular")):
        add("Angular", "Framework", 0.8, "Angular root component/template markers")
    if "data-reactroot" in lowered or "react-dom" in lowered or "__react" in lowered:
        add("React", "Framework", 0.7, "React runtime markers")
    if "vue.js" in lowered or "data-v-" in lowered or "__vue__" in lowered:
        add("Vue.js", "Framework", 0.7, "Vue runtime markers")
    if "django" in lowered and "csrfmiddlewaretoken" in lowered:
        add("Django", "Framework", 0.85, "Django CSRF form token")
    if "csrfmiddlewaretoken" in lowered and "Django" not in found:
        add("Django", "Framework", 0.6, "csrfmiddlewaretoken form field")
    if "spring" in lowered and ("whitelabel error" in lowered or "jsessionid" in cookies):
        add("Spring Boot", "Framework", 0.6, "Spring error/session markers")
    if "rails" in lowered and ("csrf-token" in lowered or "_rails" in lowered):
        add("Ruby on Rails", "Framework", 0.6, "Rails CSRF markers")

    if "jquery" in lowered:
        version = re.search(r"jquery[.-]?v?(\d+\.\d+\.\d+)", lowered)
        label = f"jQuery {version.group(1)}" if version else "jQuery"
        add(label, "JavaScript library", 0.7, "jQuery asset reference")
    if "bootstrap" in lowered:
        version = re.search(r"bootstrap[.-]?v?(\d+\.\d+\.\d+)", lowered)
        label = f"Bootstrap {version.group(1)}" if version else "Bootstrap"
        add(label, "CSS framework", 0.6, "Bootstrap asset reference")

    if "graphql" in lowered or "/graphql" in lowered:
        add("GraphQL", "API", 0.6, "GraphQL path or payload reference")
    if "swagger" in lowered or "openapi" in lowered:
        add("OpenAPI / Swagger", "API", 0.7, "Swagger/OpenAPI reference")
    if "x-aspnet-version" in {key.lower() for key in headers}:
        add("ASP.NET", "Framework", 0.95, "X-AspNet-Version header")

    if "application/json" in _header(headers, "content-type").lower() and status_code < 500:
        add("JSON API", "API", 0.5, "JSON response content type")

    return sorted(found.values(), key=lambda item: (-item.confidence, item.name))


def _classify(url: str, kind_hint: str | None = None) -> str:
    if kind_hint:
        return kind_hint
    path = (urlparse(url).path or "/").lower()
    if path.endswith((".js", ".mjs")):
        return "script"
    if "graphql" in path:
        return "graphql"
    if any(part in path for part in ("/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql")):
        return "api"
    if path.endswith((".json", ".yaml", ".yml")) and ("swagger" in path or "openapi" in path or "api-docs" in path):
        return "api"
    return "page"


def _is_sensitive(url: str) -> bool:
    path = (urlparse(url).path or "/").lower()
    parts = [part for part in re.split(r"[^a-z0-9]+", path) if part]
    return any(part in SENSITIVE_SEGMENTS for part in parts)


def _looks_auth_required(url: str, response: HttpResponse) -> bool:
    if response.status_code in (401, 403):
        return True
    location = _header(response.headers, "location").lower()
    return bool(location) and any(hint in location for hint in AUTH_PATH_HINTS)


def _safe_validate(url: str, target: ApprovedTarget, mode: str) -> str | None:
    try:
        return validate_scan_url(url, target, mode)
    except ScopeViolation:
        return None


def _extract_script_urls(text: str) -> Iterable[str]:
    for pattern in SCRIPT_URL_PATTERNS:
        for match in pattern.finditer(text[:200_000]):
            candidate = match.group(1).strip()
            if candidate and not candidate.startswith(("data:", "mailto:", "javascript:")):
                yield candidate


def _openapi_paths(payload: str) -> list[str]:
    document = _openapi_document(payload)
    if document is None:
        return []
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return []
    return [str(path) for path in paths.keys() if str(path).startswith("/")][:100]


def _openapi_document(payload: str) -> dict | None:
    """Return a real OpenAPI/Swagger document, never an HTML SPA fallback."""
    try:
        document = json.loads(payload)
    except (ValueError, TypeError):
        return None
    if not isinstance(document, dict):
        return None
    if not any(key in document for key in ("paths", "openapi", "swagger")):
        return None
    return document


def _looks_like_robots(payload: str) -> bool:
    return bool(
        re.search(r"(?im)^\s*(user-agent|disallow|allow|sitemap|crawl-delay)\s*:", payload[:20_000])
    )


def _looks_like_sitemap(payload: str) -> bool:
    return bool(re.search(r"<(urlset|sitemapindex)\b", payload[:50_000], flags=re.IGNORECASE))



def _sitemap_locations(payload: str) -> list[str]:
    return re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", payload, flags=re.IGNORECASE)[:100]


def _robots_entries(payload: str) -> tuple[list[str], list[str]]:
    disallow: list[str] = []
    sitemaps: list[str] = []
    for line in payload.splitlines()[:500]:
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith("disallow:"):
            value = stripped.split(":", 1)[1].strip()
            if value:
                disallow.append(value)
        elif lowered.startswith("sitemap:"):
            value = stripped.split(":", 1)[1].strip()
            if value:
                sitemaps.append(value)
    return disallow[:50], sitemaps[:10]


def run_recon(
    target: ApprovedTarget,
    mode: str,
    settings: Settings,
    fetcher: Callable[[str], HttpResponse] | None = None,
    max_pages: int | None = None,
    max_resources: int | None = None,
    deadline: float | None = None,
    depth: str = "standard",
    js_assets: int | None = None,
    discovery_paths: int | None = None,
) -> ReconResult:
    """Crawl the authorised scope passively and return structured discoveries.

    ``depth="deep"`` keeps the same single wall-clock deadline but spends it on a
    wider crawl, a short curated endpoint list and same-origin JavaScript bundle
    analysis. Every request remains a bounded ``GET`` inside the scope guard.
    """
    result = ReconResult()
    fetch = fetcher or (lambda url: http_get(url, settings))
    deep = str(depth).lower() == "deep"
    default_pages = settings.deep_recon_max_pages if deep else settings.recon_max_pages
    default_resources = (
        settings.deep_recon_max_resources if deep else settings.recon_max_resources
    )
    page_limit = max(1, min(max_pages or default_pages, 40))
    resource_limit = max(10, min(max_resources or default_resources, 1000))

    def budget_exhausted() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    def stop_for_budget() -> None:
        if not any("time budget" in warning for warning in result.warnings):
            result.warnings.append(
                "Reconnaissance stopped at the scan time budget; attack-surface results are partial."
            )

    seed = validate_scan_url(target.internal_url(mode), target, mode)
    origin = f"{urlsplit(seed).scheme}://{urlsplit(seed).netloc}"
    seen_urls: set[str] = set()
    resources_by_key: dict[tuple[str, str], Resource] = {}
    queue: list[str] = [seed]
    fingerprints: dict[str, TechFingerprint] = {}

    def add_resource(
        url: str,
        *,
        method: str = "GET",
        kind: str | None = None,
        source: str = "html",
        response: HttpResponse | None = None,
        parameters: list[str] | None = None,
        notes: str | None = None,
    ) -> None:
        """Add a discovery, or enrich the existing row when it is fetched later.

        A link is often discovered before the crawler requests it. The later
        response carries the status code and authentication signal, so the
        second call must merge into the first record rather than being ignored.
        """
        key = (method.upper(), url)
        # A URL's own query string is part of the parameter inventory, even when
        # no form was involved. This is how GET parameters are discovered.
        query_parameters = sorted({name for name in parse_qs(urlsplit(url).query) if name})
        parameters = sorted(set(parameters or []) | set(query_parameters))
        existing = resources_by_key.get(key)
        if existing is not None:
            if response is not None:
                existing.status_code = response.status_code
                content_type = _header(response.headers, "content-type")
                if content_type:
                    existing.content_type = content_type
                existing.auth_required = _looks_auth_required(url, response)
            if parameters:
                existing.parameters = sorted(set(existing.parameters) | set(parameters))
            if notes:
                existing.notes = notes
            return
        if len(result.resources) >= resource_limit:
            return
        status = response.status_code if response is not None else None
        content_type = _header(response.headers, "content-type") if response is not None else None
        resource = Resource(
            url=url,
            method=method.upper(),
            kind=kind or _classify(url),
            source=source,
            status_code=status,
            content_type=(content_type or None),
            auth_required=_looks_auth_required(url, response) if response is not None else False,
            sensitive=_is_sensitive(url),
            parameters=sorted(set(parameters or [])),
            notes=notes,
        )
        resources_by_key[key] = resource
        result.resources.append(resource)

    add_resource(seed, kind=_classify(seed), source="seed")

    # ---- well-known passive files -------------------------------------
    for candidate in WELL_KNOWN_FILES:
        if budget_exhausted():
            stop_for_budget()
            break
        url = _safe_validate(f"{origin}/{candidate}", target, mode)
        if not url or url in seen_urls or url == seed:
            continue
        if len(seen_urls) >= page_limit + len(WELL_KNOWN_FILES):
            break
        seen_urls.add(url)
        response = fetch(url)
        result.pages_fetched += 1
        if response.request_error:
            continue
        if response.status_code in (401, 403):
            add_resource(url, kind="api" if "json" in candidate else "file", source="well-known", response=response)
            continue
        if response.status_code >= 400 or not response.body:
            continue
        if candidate == "robots.txt":
            if not _looks_like_robots(response.body):
                continue
            disallow, sitemaps = _robots_entries(response.body)
            add_resource(url, kind="file", source="robots", response=response,
                         notes=("Disallow entries: " + ", ".join(disallow[:10])) if disallow else None)
            for sitemap in sitemaps[:5]:
                sitemap_url = _safe_validate(sitemap, target, mode)
                if sitemap_url:
                    queue.append(sitemap_url)
            continue
        if candidate == "sitemap.xml":
            if not _looks_like_sitemap(response.body):
                continue
            add_resource(url, kind="file", source="sitemap", response=response)
            for location in _sitemap_locations(response.body):
                location_url = _safe_validate(location, target, mode)
                if location_url:
                    queue.append(location_url)
            continue
        if "api-docs" in candidate or "swagger" in candidate or "openapi" in candidate:
            document = _openapi_document(response.body)
            if document is None:
                continue
            paths = _openapi_paths(response.body)
            add_resource(url, kind="api", source="openapi", response=response,
                         notes=f"{len(paths)} paths declared" if paths else None)
            for path in paths:
                api_url = _safe_validate(urljoin(origin + "/", path.lstrip("/")), target, mode)
                if api_url:
                    add_resource(api_url, kind="api", source="openapi", method="GET")
            continue
        add_resource(url, source="well-known", response=response)

    # ---- bounded same-scope crawl -------------------------------------
    crawl_pages = 0
    while queue and crawl_pages < page_limit and len(result.resources) < resource_limit:
        if budget_exhausted():
            stop_for_budget()
            break
        url = queue.pop(0)
        if url in seen_urls:
            continue
        seen_urls.add(url)
        try:
            url = validate_scan_url(url, target, mode)
        except ScopeViolation:
            continue
        response = fetch(url)
        crawl_pages += 1
        result.pages_fetched += 1
        if response.request_error:
            continue

        add_resource(url, kind=_classify(url), source="crawl", response=response, parameters=[])

        content_type = _header(response.headers, "content-type").lower()
        if response.status_code >= 400 or "html" not in content_type or not response.body:
            continue

        parser = _PageParser()
        try:
            parser.feed(response.body)
        except Exception:  # malformed markup is common and not fatal
            pass

        for fingerprint_item in fingerprint(url, response.status_code, response.headers, response.body, parser.generator):
            existing = fingerprints.get(fingerprint_item.name)
            if existing is None or fingerprint_item.confidence > existing.confidence:
                fingerprints[fingerprint_item.name] = fingerprint_item

        for href in parser.links:
            resolved = _safe_validate(urljoin(url, href), target, mode)
            if not resolved:
                continue
            resolved_path = urlparse(resolved).path or "/"
            if resolved_path.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")):
                continue
            add_resource(resolved, kind=_classify(resolved), source="html-link")
            if resolved not in seen_urls and len(queue) < page_limit * 4:
                queue.append(resolved)

        for form in parser.forms:
            action = form.get("action") or url
            resolved = _safe_validate(urljoin(url, action), target, mode)
            if not resolved:
                continue
            method = str(form.get("method") or "GET").upper()
            if method not in {"GET", "POST"}:
                method = "GET"
            add_resource(
                resolved,
                kind="form",
                source="form",
                method=method,
                parameters=[str(name) for name in form.get("inputs", [])],
                notes="HTML form (not submitted)",
            )

        for script in parser.scripts:
            resolved = _safe_validate(urljoin(url, script), target, mode)
            if resolved:
                add_resource(resolved, kind="script", source="script")

        for inline in parser.inline_scripts:
            for candidate in _extract_script_urls(inline):
                resolved = _safe_validate(urljoin(url, candidate), target, mode)
                if resolved:
                    add_resource(resolved, kind=_classify(resolved), source="javascript")

    # ---- deep profile: curated endpoint discovery ----------------------
    if deep and settings.deep_discovery_enabled:
        limit = max(
            0,
            min(
                discovery_paths
                if discovery_paths is not None
                else settings.deep_discovery_paths,
                len(DISCOVERY_PATHS),
            ),
        )
        # Probe relative to the authorised base, so a custom path prefix such
        # as https://site.tld/app is respected instead of escaping to the root.
        discovery_base = seed.rstrip("/") + "/"
        for candidate in DISCOVERY_PATHS[:limit]:
            if budget_exhausted():
                stop_for_budget()
                break
            if len(result.resources) >= resource_limit:
                break
            url = _safe_validate(urljoin(discovery_base, candidate), target, mode)
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            response = fetch(url)
            result.pages_fetched += 1
            if response.request_error or response.status_code == 0:
                continue
            add_resource(url, kind=_classify(url), source="discovery", response=response)

    # ---- deep profile: JavaScript bundle analysis ----------------------
    if deep:
        asset_limit = max(
            0,
            min(js_assets if js_assets is not None else settings.deep_js_assets, 20),
        )
        analysed = 0
        for resource in list(result.resources):
            if analysed >= asset_limit:
                break
            if budget_exhausted():
                stop_for_budget()
                break
            if len(result.resources) >= resource_limit:
                break
            if resource.kind != "script" or resource.status_code is not None:
                continue
            path = resource.url.lower().split("?")[0]
            if not path.endswith((".js", ".mjs")):
                continue
            validated = _safe_validate(resource.url, target, mode)
            if not validated or validated in seen_urls:
                continue
            seen_urls.add(validated)
            response = fetch(validated)
            analysed += 1
            result.pages_fetched += 1
            if response.request_error or response.status_code >= 400 or not response.body:
                continue
            add_resource(
                validated, kind="script", source="javascript-bundle", response=response
            )
            for candidate in _extract_script_urls(response.body):
                resolved = _safe_validate(urljoin(validated, candidate), target, mode)
                if resolved:
                    add_resource(resolved, kind=_classify(resolved), source="javascript")

    result.technologies = sorted(fingerprints.values(), key=lambda item: (-item.confidence, item.name))
    if len(result.resources) >= resource_limit:
        result.warnings.append(f"Attack-surface discovery stopped at the {resource_limit}-resource cap.")
    if crawl_pages >= page_limit:
        result.warnings.append(f"Recon crawl stopped at the {page_limit}-page cap.")
    return result


__all__ = [
    "ReconResult",
    "Resource",
    "TechFingerprint",
    "fingerprint",
    "run_recon",
]
