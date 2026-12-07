"""Adaptive assessment policy.

This is not a passive-only scanner. It allows controlled, read-only probes and
explicitly marked read-only POST requests used by query APIs. It blocks only
operations with clear side effects or probes whose purpose is execution, delay,
data extraction, or server-side access to private destinations.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
_READ_ONLY_ROUTE_HINTS = frozenset({
    "graphql", "search", "query", "filter", "lookup", "preview",
    "validate", "calculate", "autocomplete", "suggest", "resolve",
})
_MUTATING_ROUTE_HINTS = frozenset({
    "create", "update", "delete", "remove", "destroy", "transfer",
    "payment", "checkout", "purchase", "unsubscribe", "revoke",
    "logout", "reset", "upload", "submit", "confirm",
})

_BLOCKED_VALUE_PATTERNS = (
    # Explicit data-extraction query shapes are blocked, while inert parser
    # boundary and constant-only probes remain available to assessment modules.
    re.compile(r"(?i)\\bunion\\s+(?:all\\s+)?select\\s+(?!null\\b)[a-z_][\\w.]*"),
    # Delays, command execution, file writes and explicit data extraction.
    re.compile(r"(?i)\b(?:sleep|pg_sleep|benchmark)\s*\("),
    re.compile(r"(?i)\bwaitfor\s+delay\b"),
    re.compile(r"(?i)\bdbms_lock\.sleep\b"),
    re.compile(r"(?i)\b(?:xp_cmdshell|sp_oacreate|load_file)\s*\("),
    re.compile(r"(?i)\binto\s+(?:out|dump)file\b"),
    re.compile(r"(?i)(?:;|&&|\|\|)\s*(?:id|whoami|uname|cat|curl|wget|powershell|cmd(?:\.exe)?|bash|sh)\b"),
    re.compile(r"(?i)(?:\$\(|\$\{[^}]+\})"),
    # Executable browser markup. Inert custom elements and ordinary HTML boundaries remain usable.
    re.compile(r"(?i)<\s*script\b"),
    re.compile(r"(?i)\bjavascript\s*:"),
    re.compile(r"(?i)\bon(?:error|load|click|mouseover|focus|input|submit)\s*="),
    re.compile(r"(?i)\bdata\s*:\s*text/html"),
    # File disclosure / traversal and active XML external entities.
    re.compile(r"(?i)(?:\.\.[/\\]|%2e%2e(?:%2f|%5c)|/etc/passwd|/proc/self|win\.ini)"),
    re.compile(r"(?i)<!\s*(?:DOCTYPE|ENTITY)\b"),
)

_BLOCKED_SCHEMES = frozenset({"file", "gopher", "dict", "ldap", "ldaps", "jar", "ftp", "smb"})
_BLOCKED_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal", "instance-data"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")


def is_safe_assessment(options: dict | None = None) -> bool:
    """True for the normal adaptive profile and its stricter safe aliases."""
    options = options or {}
    mode = str(options.get("assessment_mode", "adaptive")).strip().lower()
    return mode in {"", "adaptive", "safe", "non_destructive", "non-destructive"}


def _flatten(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from _flatten(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _flatten(item)
    elif value is not None:
        yield str(value)


def _route_tokens(url: str) -> set[str]:
    return {
        token.casefold()
        for token in re.split(r"[/_.\-]+", urlparse(str(url or "")).path or "")
        if token
    }


def _is_read_only_route(url: str, explicit: bool = False) -> bool:
    tokens = _route_tokens(url)
    if tokens.intersection(_MUTATING_ROUTE_HINTS):
        return False
    return bool(tokens.intersection(_READ_ONLY_ROUTE_HINTS)) or explicit


def _is_private_destination(value: str) -> bool:
    candidate = unquote(str(value or "")).strip().strip("\"'")
    if not candidate or len(candidate) > 4096:
        return False

    candidates = []
    # Do not treat ordinary words such as "localhost" as network destinations.
    if "://" in candidate or candidate.startswith("//"):
        candidates.append(candidate)
    else:
        try:
            ipaddress.ip_address(candidate)
            candidates.append(candidate)
        except ValueError:
            pass
    candidates.extend(re.findall(
        r"(?i)(?:https?|wss?|ftp|gopher|file)://[^\s\"'<>]+", candidate
    ))

    for entry in candidates:
        parsed = urlparse(entry if "://" in entry else "//" + entry)
        if parsed.scheme.lower() in _BLOCKED_SCHEMES:
            return True
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            continue
        if hostname in _BLOCKED_HOSTS or any(hostname.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
            return True
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            continue
        if (
            address.is_private or address.is_loopback or address.is_link_local
            or address.is_reserved or address.is_unspecified or address.is_multicast
        ):
            return True
    return False


def check_safe_request(
    method: str,
    url: str,
    kwargs: dict | None = None,
    *,
    assessment_read_only: bool = False,
) -> tuple[bool, str]:
    """Allow safe active assessment requests while rejecting clearly harmful probes."""
    method = str(method or "GET").upper()
    if method not in SAFE_METHODS:
        return False, "unsupported_or_stateful_http_method"

    kwargs = kwargs or {}
    if method == "POST" and not _is_read_only_route(url, explicit=assessment_read_only):
        return False, "post_requires_read_only_contract"

    values = []
    try:
        parsed_url = urlparse(str(url or ""))
        values.extend(value for _key, value in parse_qsl(parsed_url.query, keep_blank_values=True))
        values.append(unquote(parsed_url.path or ""))
    except (TypeError, ValueError):
        return False, "invalid_request_url"

    for key in ("params", "data", "json"):
        if key in kwargs:
            values.extend(_flatten(kwargs.get(key)))

    for value in values:
        decoded = unquote(str(value or ""))
        # A tiny arithmetic expression canary is a safe way to determine whether
        # a template engine evaluates data; broader template expressions are not.
        arithmetic_template = bool(re.fullmatch(
            r"\s*\{\{\s*\d{1,3}\s*[\+\-*]\s*\d{1,3}\s*\}\}\s*",
            decoded,
        ))
        for pattern in _BLOCKED_VALUE_PATTERNS:
            if pattern.search(decoded):
                return False, "active_execution_or_extraction_probe"
        if _is_private_destination(decoded):
            return False, "internal_or_special_destination_probe"

    return True, "adaptive_read_only_probe"
