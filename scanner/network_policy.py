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
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Tuple
from urllib.parse import urlsplit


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
    ):
        parsed = urlsplit(target_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ScopeViolation("The scan target must be an absolute HTTP or HTTPS URL.")

        self.target_url = target_url
        self.target_host = _normalise_host(parsed.hostname)
        self.target_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        self.allowed_hosts = {_normalise_host(host) for host in allowed_hosts if host}
        self.allowed_hosts.add(self.target_host)
        self.scope_ports = {int(port) for port in scope_ports}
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
        except ScopeViolation:
            return False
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
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeViolation("Only HTTP and HTTPS URLs are allowed.")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("URLs containing embedded credentials are not allowed.")
        if not parsed.hostname:
            raise ScopeViolation("Target URL does not contain a hostname.")

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("Target URL contains an invalid port.") from exc

        return self.resolve_endpoint(parsed.hostname, port, scheme=scheme)

    def is_url_allowed(self, url: str) -> bool:
        try:
            self.authorize_url(url)
            return True
        except ScopeViolation:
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
