from __future__ import annotations

import time

from app.config import Settings
from app.scanner.custom_checks import HttpResponse
from app.scanner.recon import fingerprint, run_recon
from app.scanner.scope_guard import ApprovedTarget


def make_target(prefix: str = "/") -> ApprovedTarget:
    """A target with a fake internal host; docker mode avoids DNS resolution."""
    return ApprovedTarget(
        id="test",
        label="Test target",
        description="synthetic",
        docker_url=f"http://app.test:8080{prefix}",
        native_url=f"http://app.test:8080{prefix}",
        display_url=f"https://app.test{prefix}",
        allowed_hosts=("app.test",),
        allowed_port=8080,
        allowed_path_prefixes=(prefix,),
        safe_check_paths=(prefix,),
        is_custom=False,
    )


def response(url: str, body: str = "", headers: dict | None = None, status: int = 200) -> HttpResponse:
    return HttpResponse(
        url=url,
        status_code=status,
        headers=headers or {"content-type": "text/html; charset=utf-8"},
        body=body,
    )


PAGES = {
    "http://app.test:8080/app": response(
        "http://app.test:8080/app",
        """
        <html>
          <head>
            <meta name="generator" content="WordPress 6.4" />
            <script src="/app/static/main.js"></script>
          </head>
          <body>
            <a href="/app/admin/users">Admin</a>
            <a href="/app/search?q=apple&amp;page=2">Search</a>
            <a href="https://evil.example.net/phish">External</a>
            <a href="/other/out-of-scope">Other</a>
            <a href="/app/../../etc/passwd">Traversal</a>
            <form action="/app/login" method="post">
              <input name="username" />
              <input name="password" type="password" />
            </form>
            <script>
              fetch('/app/api/v1/users?page=1');
              const graphql = '/app/graphql';
            </script>
          </body>
        </html>
        """,
        {
            "content-type": "text/html; charset=utf-8",
            "server": "nginx/1.25.3",
            "x-powered-by": "PHP/8.2.10",
            "set-cookie": "PHPSESSID=abc123",
        },
    ),
    "http://app.test:8080/app/admin/users": response(
        "http://app.test:8080/app/admin/users", "<html><title>Admin</title></html>", status=403
    ),
    "http://app.test:8080/app/login": response("http://app.test:8080/app/login", "<html>login</html>"),
    "http://app.test:8080/app/static/main.js": response(
        "http://app.test:8080/app/static/main.js",
        "fetch('/app/api/v1/orders'); fetch('/app/api/v1/invoices');",
        {"content-type": "application/javascript"},
    ),
    "http://app.test:8080/app/api": response(
        "http://app.test:8080/app/api",
        '{"version":"1.0"}',
        {"content-type": "application/json"},
    ),
    "http://app.test:8080/app/api/v1/invoices": response(
        "http://app.test:8080/app/api/v1/invoices",
        '{"invoices": []}',
        {"content-type": "application/json"},
    ),
    "http://app.test:8080/app/api/v1/users": response(
        "http://app.test:8080/app/api/v1/users",
        '{"users": []}',
        {"content-type": "application/json"},
    ),
    "http://app.test:8080/app/graphql": response(
        "http://app.test:8080/app/graphql",
        '{"errors":[{"message":"query required"}]}',
        {"content-type": "application/json"},
    ),
}


def fetcher(url: str) -> HttpResponse:
    return PAGES.get(url, response(url, "", status=404))


def test_recon_discovers_resources_and_stays_in_scope():
    target = make_target("/app")
    result = run_recon(target, "docker", Settings(), fetcher=fetcher, max_pages=10)

    urls = {item.url for item in result.resources}
    assert "https://evil.example.net/phish" not in urls
    assert "https://app.test:8080/other/out-of-scope" not in urls
    assert all("/app" in item.url for item in result.resources)

    login = next(item for item in result.resources if item.url.endswith("/app/login"))
    assert login.kind == "form"
    assert login.method == "POST"
    assert set(login.parameters) == {"username", "password"}

    admin = next(item for item in result.resources if item.kind == "page" and "admin/users" in item.url)
    assert admin.auth_required is True
    assert admin.sensitive is True

    search = next(item for item in result.resources if "search" in item.url)
    assert set(search.parameters) == {"q", "page"}

    summary = result.summary()
    assert summary["total_forms"] == 1
    # username, password, plus q and page from the GET query string.
    assert summary["total_parameters"] == 4
    assert summary["api_endpoints"] >= 1
    assert summary["auth_required"] >= 1


def test_recon_fingerprints_with_confidence():
    headers = {
        "content-type": "text/html",
        "server": "nginx/1.25.3",
        "x-powered-by": "PHP/8.2.10",
        "set-cookie": "PHPSESSID=abc123",
    }
    body = '<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/js/x.js"></script>'
    items = {item.name: item for item in fingerprint("https://example.test/", 200, headers, body, "WordPress 6.4")}

    assert items["WordPress"].confidence >= 0.9
    assert items["PHP"].confidence >= 0.9
    assert items["Nginx"].confidence >= 0.9
    assert all(0 < item.confidence <= 1 for item in items.values())
    assert all(item.evidence for item in items.values())


def test_recon_fingerprints_angular_root_component():
    items = {
        item.name: item
        for item in fingerprint(
            "https://example.test/",
            200,
            {"content-type": "text/html"},
            "<html><app-root></app-root><script src=\"main.js\"></script></html>",
        )
    }
    assert items["Angular"].confidence >= 0.8
    assert "component" in items["Angular"].evidence.lower()


def test_recon_ignores_spa_fallback_for_well_known_files():
    """A single-page app answers every path with HTML; that is not a discovery."""

    def spa(url: str) -> HttpResponse:
        return response(url, "<html><app-root></app-root></html>")

    result = run_recon(make_target("/app"), "docker", Settings(), fetcher=spa, max_pages=3)
    assert not [item for item in result.resources if item.source in {"robots", "sitemap", "openapi"}]
    assert not [item for item in result.resources if item.url.endswith(("robots.txt", "sitemap.xml", "openapi.json"))]
    assert any(item.name == "Angular" for item in result.technologies)


def test_standard_profile_skips_deep_discovery():
    result = run_recon(make_target("/app"), "docker", Settings(), fetcher=fetcher, max_pages=5)

    assert not [item for item in result.resources if item.source == "discovery"]
    assert not [item for item in result.resources if item.source == "javascript-bundle"]


def test_deep_profile_analyses_javascript_bundles():
    result = run_recon(make_target("/app"), "docker", Settings(), fetcher=fetcher, depth="deep")

    by_url = {item.url: item for item in result.resources}
    invoices = by_url["http://app.test:8080/app/api/v1/invoices"]
    # The path exists only inside main.js, so the bundle analysis found it.
    assert invoices.source == "javascript"
    assert invoices.kind == "api"

    # The discovered bundle URL is fetched and merged into the existing row.
    bundle = by_url["http://app.test:8080/app/static/main.js"]
    assert bundle.kind == "script"
    assert bundle.status_code == 200


def test_deep_profile_runs_curated_endpoint_discovery():
    result = run_recon(make_target("/app"), "docker", Settings(), fetcher=fetcher, depth="deep")

    discovery = [item for item in result.resources if item.source == "discovery"]
    assert discovery, "deep profile should probe the curated endpoint list"
    assert all("/app" in item.url for item in discovery), "discovery must stay inside the scope"
    assert any(item.url.endswith("/app/api") for item in discovery)


def test_deep_discovery_respects_its_cap():
    result = run_recon(
        make_target("/app"), "docker", Settings(), fetcher=fetcher, depth="deep", discovery_paths=2
    )
    assert len([item for item in result.resources if item.source == "discovery"]) <= 2


def test_deep_profile_respects_the_scan_deadline():
    result = run_recon(
        make_target("/app"),
        "docker",
        Settings(),
        fetcher=fetcher,
        depth="deep",
        deadline=time.monotonic() - 1,
    )

    assert any("time budget" in warning for warning in result.warnings)
    assert not [item for item in result.resources if item.source == "discovery"]


def test_recon_does_not_follow_redirects_or_offscope_sitemaps():
    target = make_target("/app")
    calls: list[str] = []

    def redirect_fetcher(url: str) -> HttpResponse:
        calls.append(url)
        if url.endswith("/app"):
            return HttpResponse(
                url=url,
                status_code=302,
                headers={"location": "https://evil.example.net/landing", "content-type": "text/html"},
                body="",
            )
        return response(url, "", status=404)

    result = run_recon(target, "docker", Settings(), fetcher=redirect_fetcher, max_pages=3)
    assert "https://evil.example.net/landing" not in calls
    assert any(item.status_code == 302 for item in result.resources)


def test_recon_page_cap_is_enforced():
    target = make_target("/app")

    def many_links(url: str) -> HttpResponse:
        if url.endswith("/app"):
            links = "".join(f'<a href="/app/page{i}">x</a>' for i in range(20))
            return response(url, f"<html>{links}</html>")
        return response(url, "<html>ok</html>")

    result = run_recon(target, "docker", Settings(), fetcher=many_links, max_pages=3)
    assert result.pages_fetched <= 3
    assert any("page cap" in warning for warning in result.warnings)


def test_recon_uses_configured_limits_when_arguments_are_omitted():
    """The scan service calls run_recon without explicit caps."""
    target = make_target("/app")
    result = run_recon(target, "docker", Settings(), fetcher=fetcher)
    assert result.pages_fetched >= 1
    assert result.resources

