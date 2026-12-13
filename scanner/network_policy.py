"""Central outbound-scope policy for authorized security scans.

This module validates URL scope, port scope, and DNS results before target traffic.
It deliberately fails closed when a hostname cannot be resolved or resolves to a
non-public address. Internal targets require the explicit lab-only environment
override SCANNER_ALLOW_INTERNAL_TARGETS=1.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit


class ScopeViolation(ValueError):
    """Raised when an outbound target is outside the scan's approved scope."""


@dataclass(frozen=True)
class ResolvedEndpoint:
    host: str
    port: int
    scheme: str
    addresses: Tuple[str, ...]


def _normalise_host(host: str) -> str:
    value = (host or "").strip().rstrip(".").lower()
    if not value:
        raise ScopeViolation("Target URL does not contain a hostname.")
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        try:
            return value.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeViolation("Target hostname is not valid IDNA.") from exc


_SENSITIVE_QUERY_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "accesstoken", "refreshtoken",
    "idtoken", "authtoken", "authorization", "proxyauthorization",
    "apikey", "accesskey", "privatekey", "secretkey", "sharedsecret", "clientsecret", "secret", "session", "sessionid",
    "cookie", "csrf", "csrftoken", "xsrf", "signature", "credential",
    "otp", "totp", "mfa", "email", "phone", "address", "dob", "ssn",
    "authcode", "verificationcode", "oauthstate", "state", "code", "ticket", "assertion", "samlresponse",
})
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"),
    re.compile(r"(?i)^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,})$"),
    re.compile(r"(?i)^(?:bearer|basic)\s+\S{8,}$"),
)


def _is_sensitive_query_key(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(name or "").casefold())
    if normalized in _SENSITIVE_QUERY_KEYS:
        return True
    return normalized.endswith((
        "password", "passwd", "token", "secret", "apikey", "credential",
        "authorization", "sessionid", "csrftoken", "signature",
    ))


def _looks_like_secret_value(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    return any(pattern.fullmatch(text) for pattern in _SECRET_VALUE_PATTERNS)


class NetworkScopePolicy:
    """One policy object shared by HTTP, crawler, browser and raw-socket modules."""

    def __init__(
        self,
        target_url: str,
        allowed_hosts: Iterable[str],
        scope_ports: Iterable[int] = (),
        port_scan_authorized: bool = False,
        allow_internal: bool | None = None,
        resolver: Callable | None = None,
        scope_paths: Iterable[str] = (),
        exact_hosts_only: bool = False,
    ):
        parsed = urlsplit(target_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ScopeViolation("The scan target must be an absolute HTTP or HTTPS URL.")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("The scan target must not contain embedded credentials.")

        try:
            target_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("The scan target contains an invalid port.") from exc

        self.target_url = target_url
        self.target_host = _normalise_host(parsed.hostname)
        self.target_port = target_port
        self.allowed_hosts = {_normalise_host(host) for host in allowed_hosts if host}
        self.allowed_hosts.add(self.target_host)
        self.scope_ports = {int(port) for port in scope_ports}
        self.scope_paths = {str(path) for path in scope_paths if isinstance(path, str) and path}
        self.exact_hosts_only = bool(exact_hosts_only)
        self.port_scan_authorized = bool(port_scan_authorized and self.scope_ports)
        self.allow_internal = (
            os.getenv("SCANNER_ALLOW_INTERNAL_TARGETS", "0").strip() == "1"
            if allow_internal is None else bool(allow_internal)
        )
        self._resolver = resolver or socket.getaddrinfo

        # HTTP(S) and redirect ports are available by default. Other ports require
        # an explicit scope_ports entry; port scanning additionally requires opt-in.
        self.allowed_http_ports = {80, 443, self.target_port} | self.scope_ports

    @property
    def port_scan_ports(self) -> Tuple[int, ...]:
        return tuple(sorted(self.scope_ports)) if self.port_scan_authorized else ()

    def host_is_allowed(self, host: str) -> bool:
        try:
            candidate = _normalise_host(host)
        except (ScopeViolation, TypeError, ValueError, UnicodeError):
            return False
        if self.exact_hosts_only:
            return candidate in self.allowed_hosts
        return any(
            candidate == approved or candidate.endswith("." + approved)
            for approved in self.allowed_hosts
        )

    def _resolve_addresses(self, host: str, port: int) -> Tuple[str, ...]:
        try:
            literal = ipaddress.ip_address(host)
            raw_addresses = (literal.compressed,)
        except ValueError:
            try:
                records = self._resolver(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ScopeViolation(f"DNS resolution failed for approved host '{host}'.") from exc
            raw_addresses = tuple(dict.fromkeys(record[4][0] for record in records))

        if not raw_addresses:
            raise ScopeViolation(f"No usable DNS addresses were returned for '{host}'.")

        checked = []
        for raw_address in raw_addresses:
            try:
                address = ipaddress.ip_address(raw_address.split("%", 1)[0])
            except ValueError as exc:
                raise ScopeViolation(f"DNS returned an invalid address for '{host}'.") from exc

            # Link-local, multicast, unspecified and reserved ranges remain blocked,
            # even in the lab override, to avoid cloud metadata and special-use paths.
            if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
                raise ScopeViolation(f"DNS for '{host}' returned a prohibited address.")
            if not self.allow_internal and not address.is_global:
                raise ScopeViolation(
                    f"DNS for '{host}' resolved to a non-public address; internal targets are disabled."
                )
            checked.append(address.compressed)

        return tuple(dict.fromkeys(checked))

    def resolve_endpoint(
        self,
        host: str,
        port: int,
        scheme: str = "https",
        purpose: str = "http",
    ) -> ResolvedEndpoint:
        normal_host = _normalise_host(host)
        if not self.host_is_allowed(normal_host):
            raise ScopeViolation(f"Host '{normal_host}' is outside the approved scan scope.")

        try:
            numeric_port = int(port)
        except (TypeError, ValueError) as exc:
            raise ScopeViolation("Target port is invalid.") from exc
        if not 1 <= numeric_port <= 65535:
            raise ScopeViolation("Target port is outside the TCP/UDP port range.")

        if purpose == "port_scan":
            if not self.port_scan_authorized or numeric_port not in self.scope_ports:
                raise ScopeViolation(
                    f"Port {numeric_port} was not explicitly authorized for port scanning."
                )
        elif numeric_port not in self.allowed_http_ports:
            raise ScopeViolation(
                f"Port {numeric_port} is not approved. Add it explicitly to scope_ports."
            )

        addresses = self._resolve_addresses(normal_host, numeric_port)
        return ResolvedEndpoint(
            host=normal_host,
            port=numeric_port,
            scheme=(scheme or "https").lower(),
            addresses=addresses,
        )

    def authorize_url(self, url: str) -> ResolvedEndpoint:
        if not isinstance(url, str) or len(url) > 4096:
            raise ScopeViolation("Target URL is missing or too long.")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in url):
            raise ScopeViolation("Target URL contains prohibited control characters.")
        try:
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            hostname = parsed.hostname
            username, password = parsed.username, parsed.password
        except (TypeError, ValueError) as exc:
            raise ScopeViolation("Target URL is malformed.") from exc
        if scheme not in ("http", "https"):
            raise ScopeViolation("Only HTTP and HTTPS URLs are allowed.")
        if username is not None or password is not None:
            raise ScopeViolation("URLs containing embedded credentials are not allowed.")
        if "\\" in (parsed.path or ""):
            raise ScopeViolation("Backslash path separators are not allowed.")
        if self.scope_paths:
            request_path = parsed.path or "/"
            if request_path not in self.scope_paths:
                raise ScopeViolation(
                    "Request path is outside the explicitly approved critical-route test scope."
                )
        if not hostname:
            raise ScopeViolation("Target URL does not contain a hostname.")

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("Target URL contains an invalid port.") from exc

        return self.resolve_endpoint(hostname, port, scheme=scheme)

    def sanitize_discovery_url(
        self, url: str, base_url: str | None = None, _depth: int = 0
    ) -> str | None:
        """Return a safe, syntactically in-scope URL for sharing with scan engines.

        This is deliberately a no-network gate: DNS and pinned-IP validation still
        happen at the actual connection boundary. Embedded credentials and
        credential/PII-bearing query values are never propagated to shared state.
        """
        if _depth > 3 or not isinstance(url, str) or not url or len(url) > 4096:
            return None
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in url):
            return None
        try:
            absolute = urljoin(base_url or self.target_url, url.strip())
            parsed = urlsplit(absolute)
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"} or not parsed.hostname:
                return None
            if parsed.username is not None or parsed.password is not None:
                return None
            if "\\" in (parsed.path or ""):
                return None
            host = _normalise_host(parsed.hostname)
            if not self.host_is_allowed(host):
                return None
            port = parsed.port or (443 if scheme == "https" else 80)
            if port not in self.allowed_http_ports:
                return None
            path = parsed.path or "/"
            if self.scope_paths and path not in self.scope_paths:
                return None

            # Tokens embedded in path segments are not useful discovery metadata.
            for segment in path.split("/"):
                if _looks_like_secret_value(unquote(segment)):
                    return None

            try:
                query_items = parse_qsl(
                    parsed.query,
                    keep_blank_values=True,
                    strict_parsing=False,
                    max_num_fields=100,
                )
            except ValueError:
                return None
            safe_query = []
            for key, value in query_items:
                if _is_sensitive_query_key(key) or _looks_like_secret_value(value):
                    continue
                nested_value = str(value or "").strip()
                if (
                    nested_value.startswith(("http://", "https://", "//"))
                    or (nested_value.startswith("/") and "?" in nested_value)
                ):
                    nested_safe = self.sanitize_discovery_url(
                        nested_value, absolute, _depth=_depth + 1
                    )
                    if not nested_safe:
                        continue
                    value = nested_safe
                safe_query.append((key, value))

            display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
            default_port = 443 if scheme == "https" else 80
            netloc = display_host if port == default_port else f"{display_host}:{port}"
            return urlunsplit((scheme, netloc, path, urlencode(safe_query, doseq=True), ""))
        except (ScopeViolation, TypeError, ValueError, UnicodeError):
            return None

    def is_url_allowed(self, url: str) -> bool:
        try:
            self.authorize_url(url)
            return True
        except (ScopeViolation, TypeError, ValueError, UnicodeError, OSError):
            return False


class AiohttpScopeResolver:
    """aiohttp resolver that returns already-validated numeric addresses.

    This prevents aiohttp from performing an independent, unguarded DNS lookup.
    """

    def __init__(self, policy: NetworkScopePolicy):
        self.policy = policy

    async def resolve(self, host, port=0, family=socket.AF_INET):
        loop = asyncio.get_running_loop()
        endpoint = await loop.run_in_executor(
            None,
            self.policy.resolve_endpoint,
            host,
            port,
            "https" if int(port) == 443 else "http",
            "http",
        )
        records = []
        for raw_address in endpoint.addresses:
            address = ipaddress.ip_address(raw_address)
            address_family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
            if family not in (socket.AF_UNSPEC, address_family):
                continue
            records.append({
                "hostname": host,
                "host": raw_address,
                "port": int(port),
                "family": address_family,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            })
        if not records:
            raise OSError(f"No address family available for approved host '{host}'.")
        return records

    def close(self):
        return None


# Requests/urllib3 transport integration: DNS is resolved and validated once by
# the policy, then the socket connects to that numeric address (no second DNS
# lookup at the transport layer). TLS still uses the original hostname for SNI
# and certificate verification.
import socket as _socket
import functools
import urllib3.connection as _urllib3_connection
import urllib3.connectionpool as _urllib3_connectionpool
from urllib3.exceptions import NewConnectionError
from requests.adapters import HTTPAdapter


def _connect_to_validated_ip(connection, validated_ip: str):
    timeout = connection.timeout
    if hasattr(timeout, "connect_timeout"):
        timeout = timeout.connect_timeout
    try:
        sock = _socket.create_connection(
            (validated_ip, connection.port),
            timeout=timeout,
            source_address=connection.source_address,
        )
        for option in connection.socket_options or ():
            sock.setsockopt(*option)
        return sock
    except OSError as exc:
        raise NewConnectionError(
            connection, f"Failed to connect to validated address {validated_ip}:{connection.port}"
        ) from exc


class _PinnedHTTPConnection(_urllib3_connection.HTTPConnection):
    def __init__(self, *args, validated_ip=None, **kwargs):
        self._validated_ip = validated_ip
        if not self._validated_ip:
            raise ValueError("A validated numeric IP is required.")
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return _connect_to_validated_ip(self, self._validated_ip)


class _PinnedHTTPSConnection(_urllib3_connection.HTTPSConnection):
    def __init__(self, *args, validated_ip=None, **kwargs):
        self._validated_ip = validated_ip
        if not self._validated_ip:
            raise ValueError("A validated numeric IP is required.")
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return _connect_to_validated_ip(self, self._validated_ip)


class _PinnedHTTPConnectionPool(_urllib3_connectionpool.HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(_urllib3_connectionpool.HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class PinnedScopeHTTPAdapter(HTTPAdapter):
    """Requests adapter that pins each request to a validated DNS result."""

    def __init__(self, policy: NetworkScopePolicy, *args, **kwargs):
        self.policy = policy
        super().__init__(*args, **kwargs)

    def _pool_for_url(self, url: str):
        endpoint = self.policy.authorize_url(url)
        parsed = urlsplit(url)
        pool_class = (
            _PinnedHTTPSConnectionPool if parsed.scheme.lower() == "https"
            else _PinnedHTTPConnectionPool
        )
        pool = pool_class(
            host=endpoint.host,
            port=endpoint.port,
            maxsize=1,
            block=True,
        )
        # urllib3 2.x treats private connection keyword arguments differently
        # across minor releases. Bind the validated address directly to the
        # connection factory on this pool instance so it cannot be dropped.
        connection_class = (
            _PinnedHTTPSConnection if parsed.scheme.lower() == "https"
            else _PinnedHTTPConnection
        )
        pool.ConnectionCls = functools.partial(
            connection_class,
            validated_ip=endpoint.addresses[0],
        )
        return pool

    def get_connection(self, url, proxies=None):
        if proxies and any(proxies.values()):
            raise ScopeViolation(
                "Unmanaged proxy routing is disabled; configure an egress policy proxy at the worker boundary."
            )
        return self._pool_for_url(url)

    # requests 2.32+ uses this method; requests 2.31 uses get_connection().
    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        return self.get_connection(request.url, proxies=proxies)

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if proxies and any(proxies.values()):
            raise ScopeViolation(
                "Unmanaged proxy routing is disabled; configure an egress policy proxy at the worker boundary."
            )
        return super().send(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies={},
        )
