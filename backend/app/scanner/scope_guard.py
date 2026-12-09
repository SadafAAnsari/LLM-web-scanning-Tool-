"""Target scope enforcement.

Two target kinds are supported:

* bundled lab targets, loaded from ``config/approved_targets.json``;
* one user-supplied custom target, accepted only after the operator confirms
  authorisation.

A custom target is normalised to one scheme, host, port and path prefix, so a
user can enter ``example.com``, ``https://example.com:8443/app`` or a public IP
without turning the API into an arbitrary request proxy. This module blocks:

* hosts, ports and paths outside the selected custom target (including
  lookalike / userinfo tricks),
* cloud-metadata addresses and reverse-DNS names, always,
* private, loopback and link-local addresses unless ``ALLOW_PRIVATE_TARGETS`` is
  explicitly enabled by the operator,
* query strings, fragments and traversal sequences in custom targets,
* cross-origin redirects.

Together these controls keep the SSRF surface bounded. They are covered by
``backend/tests/test_scope_guard.py``.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = ("http", "https")

# Never contact these, even if an allow-list entry is misconfigured.
METADATA_IPS = {
    "169.254.169.254",  # AWS / Azure / GCP instance metadata
    "169.254.170.2",    # AWS ECS task metadata
    "100.100.100.200",  # Alibaba Cloud metadata
    "192.0.0.192",      # Oracle Cloud metadata
    "fd00:ec2::254",    # AWS instance metadata over IPv6
    "fd20:ce::254",     # Google Cloud metadata over IPv6
}

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

MAX_URL_LENGTH = 2000
MAX_CUSTOM_HOST_LENGTH = 253

# Always refused, even when private targets are explicitly enabled.
ALWAYS_BLOCKED_HOST_NAMES = {"metadata.google.internal"}
ALWAYS_BLOCKED_HOST_SUFFIXES = (".arpa",)

# Local and special-use names are refused unless ALLOW_PRIVATE_TARGETS is on.
LOCAL_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".home",
    ".lan",
    ".corp",
    ".intranet",
)
LOCAL_HOST_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


class ScopeViolation(Exception):
    """Raised when a target or URL is outside the authorised scope."""

    def __init__(self, message: str, code: str = "out_of_scope") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass(frozen=True)
class ApprovedTarget:
    id: str
    label: str
    description: str
    docker_url: str
    native_url: str
    display_url: str
    allowed_hosts: tuple[str, ...]
    allowed_port: int
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    safe_check_paths: tuple[str, ...] = ("/",)
    notes: str = ""
    is_custom: bool = False
    allow_private: bool = False

    def internal_url(self, mode: str) -> str:
        """Map the user-facing target to the URL the scanner actually calls.

        Bundled targets use an explicit per-target mapping (Compose service name
        in Docker mode, loopback in native mode). A custom target has the same
        public origin in both modes. The mapping is never inferred from the
        request URL at scan time.
        """
        if self.is_custom:
            return self.docker_url
        if mode == "docker":
            return self.docker_url
        if mode == "native":
            return self.native_url
        raise ScopeViolation(f"Unsupported lab network mode: {mode}", code="bad_mode")


def build_targets(raw_targets: list[dict]) -> dict[str, ApprovedTarget]:
    targets: dict[str, ApprovedTarget] = {}
    for entry in raw_targets:
        try:
            target = ApprovedTarget(
                id=str(entry["id"]).strip(),
                label=str(entry["label"]).strip(),
                description=str(entry.get("description", "")).strip(),
                docker_url=str(entry["docker_url"]).strip(),
                native_url=str(entry["native_url"]).strip(),
                display_url=str(entry["display_url"]).strip(),
                allowed_hosts=tuple(str(h).strip().lower() for h in entry["allowed_hosts"]),
                allowed_port=int(entry["allowed_port"]),
                allowed_path_prefixes=tuple(entry.get("allowed_path_prefixes", ["/"])),
                safe_check_paths=tuple(entry.get("safe_check_paths", ["/"])),
                notes=str(entry.get("notes", "")).strip(),
            )
        except (KeyError, TypeError, ValueError) as exc:  # pragma: no cover - config error
            raise ValueError(f"Malformed approved target entry: {entry!r}: {exc}") from exc
        if target.id in targets:
            raise ValueError(f"Duplicate approved target id: {target.id}")
        targets[target.id] = target
    return targets


def get_target(targets: dict[str, ApprovedTarget], target_id: str) -> ApprovedTarget:
    target = targets.get(target_id)
    if target is None:
        raise ScopeViolation(
            "The requested target is not in the approved target list. "
            "Choose the bundled lab, or submit a custom target with explicit authorisation.",
            code="target_not_approved",
        )
    return target


def _normalise_host(host: str) -> str:
    normalised = host.strip().lower().rstrip(".")
    if not normalised:
        raise ScopeViolation("Target URL has no hostname", code="invalid_host")
    if not normalised.isascii():
        raise ScopeViolation("Internationalised hostnames are not permitted", code="invalid_host")
    return normalised


def _format_host(host: str) -> str:
    """Bracket IPv6 literals so they can be embedded in a URL."""
    return f"[{host}]" if ":" in host else host


def _normalise_custom_path(path: str) -> str:
    """Return a safe path prefix: ``/`` or ``/something`` without a trailing slash."""
    value = path or "/"
    if not value.startswith("/"):
        value = f"/{value}"
    if "\\" in value or ".." in value or "%2e%2e" in value.lower():
        raise ScopeViolation("Path traversal sequences are not permitted", code="bad_path")
    while "//" in value:
        value = value.replace("//", "/")
    if len(value) > 1:
        value = value.rstrip("/")
    return value or "/"


def path_in_scope(path: str, prefixes: tuple[str, ...]) -> bool:
    """True when ``path`` is exactly a prefix or lives below it.

    A plain ``startswith`` would let ``/app`` match ``/apple``; requiring a
    boundary keeps a subdirectory scope honest.
    """
    for prefix in prefixes:
        if prefix == "/":
            return True
        candidate = prefix.rstrip("/")
        if path == candidate or path.startswith(f"{candidate}/"):
            return True
    return False


def assess_ip(address: str) -> str:
    """Classify an IP address for scope decisions."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ScopeViolation(f"Invalid IP address: {address}", code="invalid_ip") from exc

    # An IPv4-mapped IPv6 address (::ffff:a.b.c.d) must be judged by the IPv4
    # address it wraps. Otherwise the metadata/private checks below are
    # bypassed: ::ffff:169.254.169.254 looks like an ordinary link-local IPv6
    # address and would be allowed when ALLOW_PRIVATE_TARGETS is on.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if str(ip) in METADATA_IPS:
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "reserved"
    if any(ip in network for network in BLOCKED_NETWORKS):
        return "private"
    if ip.is_private:
        return "private"
    return "public"


def assert_resolved_addresses(host: str, allow_loopback: bool = True) -> list[str]:
    """Resolve a hostname and require every address to be acceptable.

    Used in native lab mode so a poisoned hosts file cannot redirect the scanner
    to an internal service or to cloud metadata.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeViolation(f"Hostname could not be resolved: {host}", code="unresolvable_host") from exc

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ScopeViolation(f"Hostname could not be resolved: {host}", code="unresolvable_host")

    for address in addresses:
        classification = assess_ip(address)
        if classification == "loopback" and allow_loopback:
            continue
        if classification == "metadata":
            raise ScopeViolation(
                f"Refusing to contact cloud metadata address {address}", code="metadata_address"
            )
        raise ScopeViolation(
            f"Host {host} resolves to a disallowed address ({address}: {classification})",
            code="disallowed_address",
        )
    return addresses


def assert_allowed_addresses(host: str, allow_private: bool = False) -> list[str]:
    """Resolve a custom target and require every address to be permitted.

    By default only public unicast addresses are allowed, so a custom target
    cannot become an SSRF bridge to loopback, RFC1918, cloud metadata or other
    special-use ranges. When ``ALLOW_PRIVATE_TARGETS`` is explicitly enabled,
    private, loopback and link-local answers are accepted so an operator can
    scan their own staging server; metadata and reserved addresses stay blocked.

    Resolution happens before the scan is queued and again before each request.
    A DNS answer that changes afterwards is a documented residual risk (see
    PROJECT_ARCHITECTURE.md).
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeViolation(f"Hostname could not be resolved: {host}", code="unresolvable_host") from exc

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ScopeViolation(f"Hostname could not be resolved: {host}", code="unresolvable_host")

    allowed_private = {"private", "loopback", "link_local"}
    for address in addresses:
        classification = assess_ip(address)
        if classification == "metadata":
            raise ScopeViolation(
                f"Refusing to contact cloud metadata address {address}", code="metadata_address"
            )
        if classification == "public":
            continue
        if allow_private and classification in allowed_private:
            continue
        detail = "non-public" if not allow_private else "disallowed"
        raise ScopeViolation(
            f"Custom target {host} resolves to a {detail} address ({address}: {classification})",
            code="disallowed_address",
        )
    return addresses


def assert_public_addresses(host: str) -> list[str]:
    """Backwards-compatible wrapper that always requires public addresses."""
    return assert_allowed_addresses(host, allow_private=False)


def _validate_custom_host(host: str, allow_private: bool = False) -> str:
    normalised = _normalise_host(host)
    if len(normalised) > MAX_CUSTOM_HOST_LENGTH:
        raise ScopeViolation("Hostname is too long", code="invalid_host")
    if normalised in ALWAYS_BLOCKED_HOST_NAMES or normalised.endswith(ALWAYS_BLOCKED_HOST_SUFFIXES):
        raise ScopeViolation("Cloud metadata and reverse-DNS hostnames are not permitted", code="invalid_host")

    try:
        ip = ipaddress.ip_address(normalised)
    except ValueError:
        ip = None

    if ip is not None:
        classification = assess_ip(normalised)
        if classification == "metadata":
            raise ScopeViolation(
                "Cloud metadata addresses are not permitted", code="metadata_address"
            )
        if classification == "public":
            return normalised
        if allow_private and classification in {"private", "loopback", "link_local"}:
            return normalised
        raise ScopeViolation(
            "Private, loopback and link-local IP addresses require ALLOW_PRIVATE_TARGETS=true",
            code="ip_literal_not_allowed",
        )

    if not allow_private:
        if normalised in LOCAL_HOST_NAMES or normalised.endswith(LOCAL_HOST_SUFFIXES):
            raise ScopeViolation("Local and internal hostnames are not permitted", code="invalid_host")
        if "." not in normalised:
            raise ScopeViolation(
                "Enter a public domain name such as example.com, not a single-label hostname",
                code="invalid_host",
            )
    return normalised


def build_custom_target(raw_url: str, allow_private: bool = False) -> ApprovedTarget:
    """Validate a user-supplied website and build a one-target scope.

    Accepted input is a full ``http(s)://`` URL or a bare domain. A scheme
    defaults to ``https``. The result keeps at most one host, one port and one
    path prefix; credentials, query strings and fragments are rejected. With
    ``allow_private`` (the ``ALLOW_PRIVATE_TARGETS`` setting) private, loopback
    and link-local hosts are also accepted, but cloud-metadata addresses never
    are.
    """
    value = (raw_url or "").strip()
    if not value:
        raise ScopeViolation("Enter a website domain or URL", code="missing_target_url")
    if len(value) > MAX_URL_LENGTH:
        raise ScopeViolation("Target URL is too long", code="invalid_url")
    if "://" not in value:
        value = f"https://{value}"

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeViolation("Only http:// and https:// targets are permitted", code="bad_scheme")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ScopeViolation("Credentials in URLs are not permitted", code="userinfo_not_allowed")
    if parsed.fragment:
        raise ScopeViolation("URL fragments are not permitted", code="fragment_not_allowed")
    if parsed.query:
        raise ScopeViolation("Query strings are not permitted in a custom target", code="query_not_allowed")

    path = _normalise_custom_path(parsed.path or "/")
    host = _validate_custom_host(parsed.hostname or "", allow_private=allow_private)

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ScopeViolation("Invalid port in target URL", code="bad_port") from exc
    default_port = 443 if scheme == "https" else 80
    effective_port = explicit_port if explicit_port is not None else default_port
    if not 1 <= effective_port <= 65535:
        raise ScopeViolation("Port must be between 1 and 65535", code="bad_port")

    assert_allowed_addresses(host, allow_private=allow_private)

    netloc = _format_host(host)
    if effective_port != default_port:
        netloc = f"{netloc}:{effective_port}"
    display_path = path if path != "/" else "/"
    normalised = f"{scheme}://{netloc}{display_path}"

    return ApprovedTarget(
        id="custom",
        label=f"Custom website: {netloc}",
        description=(
            "User-supplied, authorised website. Only this host, port and path prefix are in scope; "
            "the scan remains passive and non-destructive."
        ),
        docker_url=normalised,
        native_url=normalised,
        display_url=normalised,
        allowed_hosts=(host,),
        allowed_port=effective_port,
        allowed_path_prefixes=(path,),
        safe_check_paths=(path,),
        notes=(
            "Custom target validated; authorisation is attested per scan."
            + (" Private-target mode is enabled on this server." if allow_private else "")
        ),
        is_custom=True,
        allow_private=allow_private,
    )


def validate_scan_url(url: str, target: ApprovedTarget, mode: str) -> str:
    """Validate a scanner URL against the approved target and return it normalised."""
    if not url or len(url) > MAX_URL_LENGTH:
        raise ScopeViolation("Target URL is empty or too long", code="invalid_url")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ScopeViolation("Only http:// and https:// targets are permitted", code="bad_scheme")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ScopeViolation("Credentials in URLs are not permitted", code="userinfo_not_allowed")

    host = _normalise_host(parsed.hostname or "")
    if host not in target.allowed_hosts:
        raise ScopeViolation(
            f"Host '{host}' is not part of the approved target scope for '{target.id}'",
            code="host_not_allowed",
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeViolation("Invalid port in target URL", code="bad_port") from exc
    effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
    if effective_port != target.allowed_port:
        raise ScopeViolation(
            f"Port {effective_port} is not allowed; approved port is {target.allowed_port}",
            code="port_not_allowed",
        )

    path = parsed.path or "/"
    if ".." in path or "\\" in path or "%2e%2e" in path.lower():
        raise ScopeViolation("Path traversal sequences are not permitted in a target URL", code="bad_path")
    if not path_in_scope(path, target.allowed_path_prefixes):
        raise ScopeViolation(f"Path '{path}' is outside the approved path scope", code="path_not_allowed")
    if parsed.fragment:
        raise ScopeViolation("URL fragments are not permitted", code="fragment_not_allowed")

    if target.is_custom:
        # Re-resolve before every custom-target request so a poisoned DNS answer
        # cannot silently redirect the scanner to a different address class.
        assert_allowed_addresses(host, allow_private=target.allow_private)
    elif mode == "native":
        # In Docker mode the host is resolved by the Compose network, so we only
        # resolve when the scanner runs on the host itself.
        assert_resolved_addresses(host, allow_loopback=True)

    normalised = f"{parsed.scheme.lower()}://{_format_host(host)}:{effective_port}{path}"
    if parsed.query:
        normalised = f"{normalised}?{parsed.query}"
    return normalised


def validate_redirect(location: str, base_url: str, target: ApprovedTarget, mode: str) -> str:
    """Validate a redirect target: it must stay in scope and same-origin.

    The scanner never follows redirects automatically; this helper exists for
    explicit, audited same-origin navigation and for tests.
    """
    resolved = urljoin(base_url, location)
    validated = validate_scan_url(resolved, target, mode)
    base_host = urlparse(base_url).hostname
    resolved_host = urlparse(validated).hostname
    if base_host != resolved_host:
        raise ScopeViolation("Cross-origin redirects are not followed", code="cross_origin_redirect")
    return validated
