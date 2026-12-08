"""Unit tests for reconnaissance parsing helpers.

These are the pure functions behind attack-surface discovery: they decide what a
URL is, whether it looks sensitive, and which paths a robots/sitemap/OpenAPI
document advertises. None of them touches the network.
"""

from __future__ import annotations

import pytest
from app.scanner.custom_checks import HttpResponse
from app.scanner.recon import (
    _classify,
    _extract_script_urls,
    _is_sensitive,
    _looks_auth_required,
    _looks_like_robots,
    _looks_like_sitemap,
    _openapi_document,
    _openapi_paths,
    _robots_entries,
    _sitemap_locations,
)


def _response(url="http://app.test/", status=200, headers=None) -> HttpResponse:
    return HttpResponse(url=url, status_code=status, headers=headers or {}, body="")


# --- _classify -------------------------------------------------------------

@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://app.test/app.js", "script"),
        ("http://app.test/app.mjs", "script"),
        ("http://app.test/graphql", "graphql"),
        ("http://app.test/api/users", "api"),
        ("http://app.test/rest/orders", "api"),
        ("http://app.test/v2/items", "api"),
        ("http://app.test/swagger/openapi.json", "api"),
        ("http://app.test/about", "page"),
        ("http://app.test/", "page"),
    ],
)
def test_classify_recognises_common_paths(url: str, expected: str) -> None:
    assert _classify(url) == expected


def test_classify_prefers_an_explicit_hint() -> None:
    assert _classify("http://app.test/app.js", "page") == "page"


# --- _is_sensitive ---------------------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://app.test/admin/users",
        "http://app.test/wp-admin/",
        "http://app.test/api/v1/accounts",
        "http://app.test/account/billing",
        "http://app.test/debug",
    ],
)
def test_sensitive_paths_are_flagged(url: str) -> None:
    assert _is_sensitive(url) is True


@pytest.mark.parametrize("url", ["http://app.test/", "http://app.test/about", "http://app.test/blog/post"])
def test_ordinary_paths_are_not_sensitive(url: str) -> None:
    assert _is_sensitive(url) is False


# --- _looks_auth_required --------------------------------------------------

@pytest.mark.parametrize("status", [401, 403])
def test_auth_status_codes_mean_auth_is_required(status: int) -> None:
    assert _looks_auth_required("http://app.test/private", _response(status=status)) is True


def test_a_redirect_to_login_means_auth_is_required() -> None:
    response = _response(status=302, headers={"location": "/auth/login?next=/admin"})
    assert _looks_auth_required("http://app.test/admin", response) is True


def test_a_plain_response_does_not_require_auth() -> None:
    assert _looks_auth_required("http://app.test/", _response()) is False


# --- _extract_script_urls --------------------------------------------------

def test_extract_script_urls_finds_src_and_inline_fetches() -> None:
    text = """
    <script src='/static/app.js'></script>
    <script>fetch('/api/v1/orders');</script>
    """
    found = set(_extract_script_urls(text))
    assert "/static/app.js" in found
    assert "/api/v1/orders" in found


@pytest.mark.parametrize("value", ["data:text/javascript,alert(1)", "mailto:a@b.test", "javascript:alert(1)"])
def test_extract_script_urls_ignores_non_http_schemes(value: str) -> None:
    assert list(_extract_script_urls(f"src='{value}'")) == []


# --- OpenAPI ---------------------------------------------------------------

def test_openapi_document_accepts_swagger_and_openapi() -> None:
    assert _openapi_document('{"swagger": "2.0", "paths": {}}') is not None
    assert _openapi_document('{"openapi": "3.1.0", "paths": {}}') is not None


@pytest.mark.parametrize(
    "payload",
    [
        "<html><body>Single page app</body></html>",
        '{"version": "1.0"}',
        "[1, 2, 3]",
        "not json",
    ],
)
def test_openapi_document_rejects_non_documents(payload: str) -> None:
    assert _openapi_document(payload) is None


def test_openapi_paths_only_returns_rooted_paths() -> None:
    payload = '{"openapi": "3.1.0", "paths": {"/users": {}, "relative": {}, "/orders": {}}}'
    assert _openapi_paths(payload) == ["/users", "/orders"]


def test_openapi_paths_is_empty_for_a_non_document() -> None:
    assert _openapi_paths("<html></html>") == []


# --- robots and sitemap ----------------------------------------------------

def test_robots_detection() -> None:
    assert _looks_like_robots("User-agent: *\nDisallow: /admin") is True
    assert _looks_like_robots("<html></html>") is False


def test_robots_entries_split_disallow_and_sitemaps() -> None:
    payload = """
    User-agent: *
    Disallow: /admin
    Disallow: /private

    Sitemap: https://app.test/sitemap.xml
    """
    disallow, sitemaps = _robots_entries(payload)
    assert disallow == ["/admin", "/private"]
    assert sitemaps == ["https://app.test/sitemap.xml"]


def test_robots_entries_ignore_empty_values() -> None:
    disallow, sitemaps = _robots_entries("Disallow:\nSitemap:\n")
    assert disallow == []
    assert sitemaps == []


def test_sitemap_detection() -> None:
    assert _looks_like_sitemap('<?xml version="1.0"?><urlset></urlset>') is True
    assert _looks_like_sitemap('<?xml version="1.0"?><sitemapindex></sitemapindex>') is True
    assert _looks_like_sitemap("<html></html>") is False


def test_sitemap_locations_are_extracted() -> None:
    payload = "<urlset><url><loc>https://app.test/a</loc></url><url><loc>https://app.test/b</loc></url></urlset>"
    assert _sitemap_locations(payload) == ["https://app.test/a", "https://app.test/b"]
