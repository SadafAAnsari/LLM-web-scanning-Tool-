from __future__ import annotations

import socket

import pytest
from app.config import PROJECT_ROOT
from app.scanner.scope_guard import (
    ScopeViolation,
    assert_public_addresses,
    assert_resolved_addresses,
    assess_ip,
    build_custom_target,
    build_targets,
    get_target,
    validate_redirect,
    validate_scan_url,
)

PUBLIC_ADDRESS = "93.184.216.34"


def fake_dns(monkeypatch, *addresses: str) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses
        ],
    )

TARGETS = build_targets(
    [
        {
            "id": "juice-shop",
            "label": "OWASP Juice Shop",
            "description": "lab",
            "docker_url": "http://juice-shop:3000",
            "native_url": "http://127.0.0.1:3000",
            "display_url": "http://localhost:3000",
            "allowed_hosts": ["juice-shop", "localhost", "127.0.0.1"],
            "allowed_port": 3000,
            "allowed_path_prefixes": ["/"],
            "safe_check_paths": ["/"],
        }
    ]
)
TARGET = TARGETS["juice-shop"]


def test_approved_target_loads_from_repository_config():
    raw = __import__("json").loads((PROJECT_ROOT / "config" / "approved_targets.json").read_text("utf-8"))
    targets = build_targets(raw["targets"])
    assert "juice-shop" in targets
    assert targets["juice-shop"].allowed_port == 3000


def test_native_and_docker_mapping_is_explicit():
    assert TARGET.internal_url("native") == "http://127.0.0.1:3000"
    assert TARGET.internal_url("docker") == "http://juice-shop:3000"
    with pytest.raises(ScopeViolation):
        TARGET.internal_url("kubernetes")


def test_valid_native_url_accepted():
    assert validate_scan_url("http://127.0.0.1:3000/", TARGET, "native") == "http://127.0.0.1:3000/"


def test_external_target_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("https://example.com/", TARGET, "native")
    assert excinfo.value.code == "host_not_allowed"


def test_userinfo_trick_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("http://localhost:3000@evil.example.com/", TARGET, "native")
    assert excinfo.value.code == "userinfo_not_allowed"


def test_unapproved_port_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("http://127.0.0.1:8080/", TARGET, "native")
    assert excinfo.value.code == "port_not_allowed"


def test_cloud_metadata_address_is_classified_and_blocked():
    assert assess_ip("169.254.169.254") == "metadata"
    assert assess_ip("127.0.0.1") == "loopback"
    assert assess_ip("10.1.2.3") == "private"
    assert assess_ip("8.8.8.8") == "public"


def test_ipv4_mapped_ipv6_addresses_are_classified_by_the_wrapped_ipv4():
    assert assess_ip("::ffff:169.254.169.254") == "metadata"
    assert assess_ip("::ffff:169.254.170.2") == "metadata"
    assert assess_ip("::ffff:127.0.0.1") == "loopback"
    assert assess_ip("::ffff:10.0.0.1") == "private"
    assert assess_ip("::ffff:8.8.8.8") == "public"


def test_ipv4_mapped_metadata_target_is_rejected_even_in_private_mode():
    with pytest.raises(ScopeViolation) as excinfo:
        build_custom_target("http://[::ffff:169.254.169.254]/", allow_private=True)
    assert excinfo.value.code == "metadata_address"


def test_ipv6_metadata_addresses_are_blocked_even_in_private_mode():
    assert assess_ip("fd00:ec2::254") == "metadata"
    assert assess_ip("fd20:ce::254") == "metadata"
    for url in ("http://[fd00:ec2::254]/", "http://[fd20:ce::254]/"):
        with pytest.raises(ScopeViolation) as excinfo:
            build_custom_target(url, allow_private=True)
        assert excinfo.value.code == "metadata_address"


def test_resolution_to_metadata_is_blocked(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    with pytest.raises(ScopeViolation) as excinfo:
        assert_resolved_addresses("localhost")
    assert excinfo.value.code == "metadata_address"


def test_resolution_to_private_range_is_blocked(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))],
    )
    with pytest.raises(ScopeViolation) as excinfo:
        assert_resolved_addresses("localhost")
    assert excinfo.value.code == "disallowed_address"


def test_path_traversal_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("http://127.0.0.1:3000/../admin", TARGET, "native")
    assert excinfo.value.code == "bad_path"


def test_non_http_scheme_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("file:///C:/Windows/win.ini", TARGET, "native")
    assert excinfo.value.code == "bad_scheme"


def test_cross_origin_redirect_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_redirect("http://evil.example.com/login", "http://127.0.0.1:3000/", TARGET, "native")
    assert excinfo.value.code in {"host_not_allowed", "cross_origin_redirect"}


def test_same_origin_redirect_allowed():
    resolved = validate_redirect("/rest/products", "http://127.0.0.1:3000/", TARGET, "native")
    assert resolved == "http://127.0.0.1:3000/rest/products"


def test_unknown_target_id_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        get_target(TARGETS, "production-bank")
    assert excinfo.value.code == "target_not_approved"


def test_fragment_rejected():
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("http://127.0.0.1:3000/#admin", TARGET, "native")
    assert excinfo.value.code == "fragment_not_allowed"


def test_missing_host_rejected():
    with pytest.raises(ScopeViolation):
        validate_scan_url("http://:3000/", TARGET, "native")


# ---------------------------------------------------------------------------
# Custom authorised websites
# ---------------------------------------------------------------------------


def test_custom_target_accepts_public_domain(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    target = build_custom_target("example.com")

    assert target.is_custom is True
    assert target.id == "custom"
    assert target.display_url == "https://example.com/"
    assert target.allowed_hosts == ("example.com",)
    assert target.allowed_port == 443
    assert target.safe_check_paths == ("/",)
    assert target.internal_url("native") == "https://example.com/"
    assert target.internal_url("docker") == "https://example.com/"


def test_custom_target_honours_explicit_http_scheme(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    target = build_custom_target("http://example.com")

    assert target.display_url == "http://example.com/"
    assert target.allowed_port == 80


def test_custom_target_accepts_default_port_and_trailing_dot(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    target = build_custom_target("https://example.com.:443/")

    assert target.display_url == "https://example.com/"


def test_custom_target_accepts_public_ip_literals(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    target = build_custom_target("https://93.184.216.34/")

    assert target.allowed_hosts == ("93.184.216.34",)
    assert target.display_url == "https://93.184.216.34/"


def test_private_ip_literal_requires_opt_in(monkeypatch):
    fake_dns(monkeypatch, "192.168.1.10")

    with pytest.raises(ScopeViolation) as excinfo:
        build_custom_target("http://192.168.1.10:8080")
    assert excinfo.value.code == "ip_literal_not_allowed"

    target = build_custom_target("http://192.168.1.10:8080", allow_private=True)
    assert target.allowed_port == 8080
    assert target.display_url == "http://192.168.1.10:8080/"
    assert target.allow_private is True


def test_metadata_address_rejected_even_in_private_mode(monkeypatch):
    fake_dns(monkeypatch, "169.254.169.254")

    with pytest.raises(ScopeViolation) as excinfo:
        build_custom_target("http://169.254.169.254/", allow_private=True)
    assert excinfo.value.code == "metadata_address"


def test_custom_target_rejects_local_and_single_label_hosts():
    for value in ("localhost", "https://localhost/", "intranet", "printer.local", "app.internal"):
        with pytest.raises(ScopeViolation) as excinfo:
            build_custom_target(value)
        assert excinfo.value.code == "invalid_host", value


def test_private_hostnames_require_opt_in(monkeypatch):
    fake_dns(monkeypatch, "127.0.0.1")

    with pytest.raises(ScopeViolation) as excinfo:
        build_custom_target("http://localhost:3000")
    assert excinfo.value.code == "invalid_host"

    target = build_custom_target("http://localhost:3000", allow_private=True)
    assert target.display_url == "http://localhost:3000/"
    assert target.allow_private is True


def test_custom_target_accepts_custom_port_and_path(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    target = build_custom_target("https://example.com:8443/admin")

    assert target.display_url == "https://example.com:8443/admin"
    assert target.allowed_port == 8443
    assert target.allowed_path_prefixes == ("/admin",)
    assert target.safe_check_paths == ("/admin",)

    assert (
        validate_scan_url("https://example.com:8443/admin/users", target, "native")
        == "https://example.com:8443/admin/users"
    )
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("https://example.com:8443/administrator", target, "native")
    assert excinfo.value.code == "path_not_allowed"
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("https://example.com:8443/", target, "native")
    assert excinfo.value.code == "path_not_allowed"


def test_custom_target_rejects_queries_fragments_and_credentials(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)

    cases = {
        "https://example.com/?q=1": "query_not_allowed",
        "https://example.com/#top": "fragment_not_allowed",
        "https://user:pass@example.com/": "userinfo_not_allowed",
        "ftp://example.com/": "bad_scheme",
        "https://example.com/../../etc/passwd": "bad_path",
    }
    for value, code in cases.items():
        with pytest.raises(ScopeViolation) as excinfo:
            build_custom_target(value)
        assert excinfo.value.code == code, value


def test_custom_target_rejects_non_public_dns_answers(monkeypatch):
    cases = {
        "10.0.0.5": "disallowed_address",
        "192.168.1.10": "disallowed_address",
        "127.0.0.1": "disallowed_address",
        "169.254.169.254": "metadata_address",
    }
    for address, code in cases.items():
        fake_dns(monkeypatch, address)
        with pytest.raises(ScopeViolation) as excinfo:
            build_custom_target("example.com")
        assert excinfo.value.code == code, address


def test_custom_target_rejects_mixed_public_and_private_answers(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS, "10.0.0.5")

    with pytest.raises(ScopeViolation) as excinfo:
        assert_public_addresses("example.com")
    assert excinfo.value.code == "disallowed_address"


def test_custom_target_rejects_unresolvable_host(monkeypatch):
    def fail(host, port):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)

    with pytest.raises(ScopeViolation) as excinfo:
        build_custom_target("does-not-exist.example")
    assert excinfo.value.code == "unresolvable_host"


def test_custom_target_is_re_resolved_before_each_request(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)
    target = build_custom_target("example.com")

    # DNS changes after validation and now points at loopback.
    fake_dns(monkeypatch, "127.0.0.1")
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("https://example.com/", target, "native")
    assert excinfo.value.code == "disallowed_address"


def test_custom_target_scan_url_is_confined_to_its_origin(monkeypatch):
    fake_dns(monkeypatch, PUBLIC_ADDRESS)
    target = build_custom_target("example.com")

    assert validate_scan_url("https://example.com/", target, "native") == "https://example.com:443/"
    with pytest.raises(ScopeViolation) as excinfo:
        validate_scan_url("https://www.example.com/", target, "native")
    assert excinfo.value.code == "host_not_allowed"
