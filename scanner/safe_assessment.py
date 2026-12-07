"""Default non-destructive request policy for application security assessment.

The policy permits low-impact, read-only observation and controlled data-boundary
probes. It blocks state-changing HTTP methods and probes designed to execute code,
extract data, delay execution, traverse server files, or reach private destinations.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_BLOCKED_VALUE_PATTERNS = (
    re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b"),
    re.compile(r"(?i)\b(?:sleep|pg_sleep|benchmark)\s*\("),
    re.compile(r"(?i)\bwaitfor\s+delay\b"),
    re.compile(r"(?i)\bdbms_lock\.sleep\b"),
    re.compile(r"(?i)\b(?:xp_cmdshell|sp_oacreate|load_file)\s*\("),
    re.compile(r"(?i)\binto\s+(?:out|dump)file\b"),
    re.compile(r"(?i)(?:php|expect|phar|zip|data)://"),
    re.compile(r"(?i)(?:\[\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin)\]|" + r'"\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin)"\s*:'),
    re.compile(r"(?i)(?:;|&&|\|\|)\s*(?:id|whoami|uname|cat|curl|wget|powershell|cmd(?:\.exe)?|bash|sh)\b"),
    re.compile(r"(?i)(?:\$\(|\$\{[^}]+\})"),
    re.compile(r"(?i)<\s*script\b"),
    re.compile(r"(?i)\bjavascript\s*:"),
    re.compile(r"(?i)\bon(?:error|load|click|mouseover|focus|input|submit)\s*="),
    re.compile(r"(?i)\bdata\s*:\s*text/html"),
    re.compile(r"(?i)(?:\{\{.*?\}\}|\{%.*?%\}|<%.*?%>)"),
    re.compile(r"(?i)<!\s*(?:DOCTYPE|ENTITY)\b"),
    re.compile(r"(?i)(?:\.\.[/\\]|%2e%2e(?:%2f|%5c)|/etc/passwd|/proc/self|win\.ini)"),
    re.compile(r"(?i)(?:\*\)\s*\(\s*objectclass\s*=|\)\s*\(\s*!\s*\()"),
)

_BLOCKED_SCHEMES = frozenset({"file", "gopher", "dict", "ldap", "ldaps", "jar", "ftp", "smb"})
_BLOCKED_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal", "instance-data"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")


def is_safe_assessment(options: dict | None = None) -> bool:
    """Fail closed: the normal application profile is always non-destructive."""
    options = options or {}
    mode = str(options.get("assessment_mode", "non_destructive")).strip().lower()
    return mode in {"", "safe", "non_destructive", "non-destructive", "passive"}


def _flatten(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from _flatten(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _flatten(item)
    elif value is not None:
        yield str(value)


def _is_private_destination(value: str) -> bool:
    candidate = unquote(str(value or "")).strip().strip("\"'")
    if not candidate or len(candidate) > 4096:
        return False
    candidates = [candidate]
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


def check_safe_request(method: str, url: str, kwargs: dict | None = None) -> tuple[bool, str]:
    """Return whether an outbound request is safe under the default profile."""
    method = str(method or "GET").upper()
    if method not in SAFE_METHODS:
        return False, "state_changing_http_method"

    kwargs = kwargs or {}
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
        if any(pattern.search(decoded) for pattern in _BLOCKED_VALUE_PATTERNS):
            return False, "active_execution_or_extraction_probe"
        if _is_private_destination(decoded):
            return False, "internal_or_special_destination_probe"

    return True, "read_only_or_inert_probe"
