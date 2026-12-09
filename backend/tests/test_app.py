"""Application-level behaviour: the root payload, defensive headers and CORS.

The individual API endpoints have their own tests. This file pins the pieces
the application factory adds around every route.
"""

from __future__ import annotations


def test_root_advertises_the_documented_endpoints(client) -> None:
    payload = client.get("/").json()
    assert payload["name"] == "SENTINELAI"
    assert payload["docs"] == "/docs"
    assert payload["health"] == "/api/health"
    assert payload["dashboard"] == "/api/dashboard"


def test_every_response_sets_defensive_headers(client) -> None:
    for path in ("/", "/api/health", "/api/does-not-exist"):
        response = client.get(path)
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "no-referrer"


def test_cors_allows_the_configured_origin(client) -> None:
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_cors_rejects_an_unknown_origin(client) -> None:
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://evil.test",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers
