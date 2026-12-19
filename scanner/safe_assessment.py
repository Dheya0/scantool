"""Adaptive assessment policy.

This is not a passive-only scanner. It allows controlled, read-only probes and
explicitly marked read-only POST requests used by query APIs. It blocks only
operations with clear side effects or probes whose purpose is execution, delay,
data extraction, or server-side access to private destinations.
"""
from __future__ import annotations

import ipaddress
import json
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
    "checkout", "purchase", "unsubscribe", "revoke", "logout", "reset",
    "upload", "submit", "confirm", "approve", "disable", "enable",
    "activate", "deactivate", "grant", "invite", "restore", "import",
    "archive", "publish", "withdraw", "deposit", "payout", "execute",
    "invoke", "run", "save", "start", "stop", "mutation", "write", "stateful",
})
_MUTATING_QUERY_KEYS = frozenset({
    "action", "action_type", "operation", "op", "do", "command", "cmd",
    "intent", "task", "transition", "submit", "form_action",
    "workflow_action", "method", "_method", "event", "operation_type",
    "graphql_operation", "http_method", "request_method",
})

_BLOCKED_VALUE_PATTERNS = (
    # Explicit data-extraction query shapes are blocked, while inert parser
    # boundary and constant-only probes remain available to assessment modules.
    re.compile(r"(?i)\bunion\s+(?:all\s+)?select\s+(?!null\b)[a-z_][\w.]*"),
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


def _decode_policy_token(value: str, *, rounds: int = 3) -> str:
    """Decode bounded URL encoding before matching action tokens."""
    token = str(value or "")
    for _ in range(rounds):
        decoded = unquote(token)
        if decoded == token:
            break
        token = decoded
    return token.casefold()


def _policy_tokens(value: Any) -> list[str]:
    """Normalize URL/body identifiers, including camelCase API field names."""
    decoded = str(value or "")
    for _ in range(3):
        candidate = unquote(decoded)
        if candidate == decoded:
            break
        decoded = candidate
    decoded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", decoded)
    return re.findall(r"[a-z0-9]+", decoded.casefold())


def _is_mutating_route(url: str) -> bool:
    """Fail closed on explicit state transitions in paths and action query parameters."""
    try:
        parsed = urlparse(str(url or ""))
        decoded_path = _decode_policy_token(parsed.path or "")
        # A remaining encoded triplet can hide another path decoding layer.
        if re.search(r"%[0-9a-f]{2}", decoded_path, re.IGNORECASE):
            return True
        segments = set(_policy_tokens(parsed.path or ""))
        if segments.intersection(_MUTATING_ROUTE_HINTS):
            return True
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
    except (TypeError, ValueError, UnicodeError):
        # Invalid or excessively large URLs must never become probeable.
        return True

    for raw_key, raw_value in query_pairs:
        key = _decode_policy_token(raw_key)
        value = _decode_policy_token(raw_value)
        key_tokens = _policy_tokens(raw_key)
        value_tokens = _policy_tokens(raw_value)
        normalized_key = "_".join(key_tokens)
        compact_value = "".join(value_tokens)
        if set(key_tokens).intersection(_MUTATING_ROUTE_HINTS):
            return True
        if normalized_key in _MUTATING_QUERY_KEYS and any(
            compact_value.startswith(action) for action in _MUTATING_ROUTE_HINTS
        ):
            return True
        if normalized_key in {"method", "_method"} and value in {"put", "patch", "delete", "trace", "connect"}:
            return True
    return False


def _contains_mutating_action_content(value: Any, *, depth: int = 0) -> bool:
    if depth > 12:
        return True
    if isinstance(value, dict):
        return any(
            _contains_mutating_action_content(item, depth=depth + 1)
            for item in value.values()
        )
    if isinstance(value, (list, tuple, set)):
        return any(
            _contains_mutating_action_content(item, depth=depth + 1)
            for item in value
        )
    tokens = _policy_tokens(value)
    compact = "".join(tokens)
    if any(compact.startswith(action) for action in _MUTATING_ROUTE_HINTS):
        return True
    return bool(set(tokens).intersection(_MUTATING_ROUTE_HINTS))


def _graphql_document_has_stateful_operation(document: Any) -> bool:
    """Reject GraphQL write/stream operation definitions before any POST is sent."""
    if not isinstance(document, str) or len(document) > 64_000:
        return False
    # Remove comments and quoted values so keywords are operation definitions,
    # not ordinary user text, field names, or string contents.
    cleaned = re.sub(r'(?m)#.*$', '', document)
    cleaned = re.sub(r'(?s)""".*?"""', ' ', cleaned)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', ' ', cleaned)
    return bool(re.search(
        r'(?i)\b(?:mutation|subscription)\s*(?:[_A-Za-z][_0-9A-Za-z]*\s*)?\{',
        cleaned,
    ))


def _mutating_action_pair(key_value: Any, child: Any) -> bool:
    key_tokens = _policy_tokens(key_value)
    normalized_key = "_".join(key_tokens)
    if set(key_tokens).intersection(_MUTATING_ROUTE_HINTS):
        return True
    if normalized_key in {
        "x_http_method_override", "http_method_override",
        "x_method_override", "x_http_method", "x_original_method",
    }:
        override_method = _decode_policy_token(str(child)).strip()
        return override_method in {
            "put", "patch", "delete", "trace", "connect",
            "proppatch", "lock", "unlock",
        }
    if normalized_key in _MUTATING_QUERY_KEYS:
        return _contains_mutating_action_content(child)
    return False


def _contains_mutating_action_field(value: Any, *, depth: int = 0) -> bool:
    """Find state-changing operation fields inside structured request parameters."""
    if depth > 12:
        return True
    if isinstance(value, dict):
        for raw_key, child in value.items():
            normalized_key = "_".join(_policy_tokens(raw_key))
            if normalized_key in {"query", "graphql_query"} and _graphql_document_has_stateful_operation(child):
                return True
            if _mutating_action_pair(raw_key, child):
                return True
            if _contains_mutating_action_field(child, depth=depth + 1):
                return True
        return False
    if isinstance(value, (list, tuple)):
        # requests accepts both mappings and [(name, value), ...] pairs.
        if (
            isinstance(value, tuple)
            and len(value) == 2
            and isinstance(value[0], (str, bytes))
            and _mutating_action_pair(
                value[0].decode("utf-8", "replace") if isinstance(value[0], bytes) else value[0],
                value[1],
            )
        ):
            return True
        return any(
            _contains_mutating_action_field(item, depth=depth + 1)
            for item in value
        )
    if isinstance(value, str):
        if len(value) > 64_000:
            return True
        candidate = value.strip()
        if candidate.startswith(("{", "[")):
            try:
                decoded = json.loads(candidate)
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, (dict, list)):
                return _contains_mutating_action_field(decoded, depth=depth + 1)
        if "=" in candidate and not candidate.startswith("<"):
            try:
                pairs = parse_qsl(candidate, keep_blank_values=True, max_num_fields=100)
            except ValueError:
                return True
            if pairs and _contains_mutating_action_field(
                [(key, item) for key, item in pairs], depth=depth + 1
            ):
                return True
    return False


def has_method_override_headers(headers: Any) -> bool:
    """Only inspect known HTTP method-override headers, never arbitrary browser headers."""
    if not isinstance(headers, dict):
        return False
    override_names = {
        "x-http-method-override",
        "x-method-override",
        "x-original-method",
        "x-http-method",
        "http-method-override",
    }
    for raw_name, raw_value in headers.items():
        name = "-".join(_policy_tokens(raw_name))
        # Also normalize the conventional hyphenated spelling.
        compact_name = name.replace("_", "-")
        if compact_name not in override_names:
            continue
        method = str(raw_value or "").strip().casefold()
        if method in {"put", "patch", "delete", "trace", "connect", "proppatch", "lock", "unlock"}:
            return True
    return False


def has_stateful_operation_parameters(value: Any) -> bool:
    """Public request-policy predicate for mutation-bearing structured inputs."""
    return _contains_mutating_action_field(value)


def is_stateful_request_target(url: str) -> bool:
    """Public predicate for state-changing route and query-parameter semantics."""
    return _is_mutating_route(url)


def _is_read_only_route(url: str, explicit: bool = False) -> bool:
    if _is_mutating_route(url):
        return False
    tokens = _route_tokens(url)
    return bool(tokens.intersection(_READ_ONLY_ROUTE_HINTS)) or explicit


_CRITICAL_QUERY_MARKERS = frozenset({
    "id", "uuid", "object", "resource", "entity", "item",
    "owner", "tenant", "subject",
})


_CRITICAL_ROUTE_MARKERS = frozenset({
    "login", "signin", "logout", "signout", "oauth", "authorize",
    "authorization", "token", "session", "password", "reset", "forgot",
    "register", "signup", "mfa", "otp", "2fa", "sso", "saml", "oidc",
    "admin", "administrator", "user", "users", "role", "roles",
    "permission", "permissions", "privilege", "privileges", "acl",
    "access-control", "staff", "payment", "payments", "checkout",
    "purchase", "cart", "refund", "transfer", "withdraw", "deposit",
    "payout", "wallet", "billing", "invoice", "invoices", "bank",
    "funds", "subscription", "export", "download", "backup", "report",
    "reports", "document", "documents", "file", "files", "record",
    "records", "customer", "customers", "client", "clients", "profile",
    "profiles", "account", "accounts", "delete", "remove", "destroy",
    "create", "update", "submit", "confirm", "approve", "revoke",
    "disable", "enable", "upload", "import", "invite", "cancel",
    "archive", "publish", "restore", "tenant", "owner", "member",
    "employee", "group", "execute", "invoke", "run", "save", "start", "stop",
    "activate", "deactivate", "grant", "mutation", "subscription", "write", "stateful",
})


def is_critical_route(url: str) -> bool:
    """Classify sensitive path and object-reference query routes for separate approval."""
    try:
        parsed = urlparse(str(url or ""))
        path = _decode_policy_token(parsed.path or "")
        if re.search(r"%[0-9a-f]{2}", path, re.IGNORECASE):
            return True
        path_tokens = set(_policy_tokens(parsed.path or ""))
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
        query_tokens = {
            token
            for raw_key, _value in query_pairs
            for token in _policy_tokens(raw_key)
        }
    except (TypeError, ValueError, UnicodeError):
        return True
    return bool(
        path_tokens.intersection(_CRITICAL_ROUTE_MARKERS)
        or query_tokens.intersection(_CRITICAL_ROUTE_MARKERS | _CRITICAL_QUERY_MARKERS)
    )


def is_critical_route_test_authorized(url: str, options: dict | None = None) -> bool:
    """Require the audited, exact-path child-scan consent workflow for critical routes."""
    options = options if isinstance(options, dict) else {}
    if options.get("critical_route_test") is not True:
        return False
    if not options.get("critical_route_parent_scan_id") or not options.get("critical_route_asset_key"):
        return False
    raw_paths = options.get("scope_paths", [])
    if isinstance(raw_paths, str):
        paths = {raw_paths}
    elif isinstance(raw_paths, (list, tuple, set)):
        paths = {str(item) for item in raw_paths if item}
    else:
        paths = set()
    try:
        selected_path = urlparse(str(url or "")).path or "/"
    except (TypeError, ValueError):
        return False
    return bool(paths and selected_path in paths)



def is_critical_route_active_test_allowed(url: str, options: dict | None = None) -> bool:
    """Allow active probes only through the audited exact-path child-scan workflow."""
    return not is_critical_route(url) or is_critical_route_test_authorized(url, options)


def is_critical_route_discovery_allowed(
    url: str,
    options: dict | None = None,
    *,
    method: str = "GET",
    request_kwargs: dict | None = None,
) -> bool:
    """Permit a bodyless, read-only discovery fetch without authorizing active probes.

    General target authorization covers observing an in-scope page. It does not
    authorize POST replay, payload injection, state transitions, or exposure of
    credential-bearing query strings. Those remain behind the active-test gate.
    """
    options = options if isinstance(options, dict) else {}
    if not is_critical_route(url):
        return True
    if options.get("authorization") is not True:
        return False
    if str(method or "GET").upper() != "GET":
        return False
    kwargs = request_kwargs if isinstance(request_kwargs, dict) else {}
    if any(kwargs.get(field) not in (None, "", {}, []) for field in ("params", "data", "json")):
        return False
    if has_method_override_headers(kwargs.get("headers")):
        return False
    if is_stateful_request_target(url):
        return False

    try:
        query_pairs = parse_qsl(urlparse(str(url or "")).query, keep_blank_values=True, max_num_fields=100)
    except (TypeError, ValueError, UnicodeError):
        return False
    sensitive_query_tokens = {
        "password", "passwd", "secret", "token", "session", "cookie",
        "authorization", "credential", "signature", "csrf", "xsrf",
        "otp", "totp",
    }
    for name, _value in query_pairs:
        token_list = _policy_tokens(name)
        tokens = set(token_list)
        compact_name = "".join(token_list)
        if tokens.intersection(sensitive_query_tokens) or compact_name in {
            "apikey", "privatekey", "accesskey", "sessionid",
        }:
            return False
    return True


def is_read_only_assessment_endpoint(
    url: str,
    context: dict | None = None,
    extra_read_only_hints=(),
    *,
    require_explicit: bool = False,
) -> bool:
    """Classify a POST/query endpoint from explicit API semantics plus conservative route hints.

    Explicit OpenAPI/GraphQL metadata takes precedence over naming heuristics,
    but never overrides a route segment that clearly performs a state transition.
    """
    context = context if isinstance(context, dict) else {}
    if _is_mutating_route(url):
        return False

    operation = context.get("operation", {})
    operation = operation if isinstance(operation, dict) else {}
    operation_type = str(
        context.get("operation_type")
        or context.get("graphql_operation")
        or operation.get("operation_type")
        or operation.get("type")
        or ""
    ).strip().casefold()
    field = context.get("field", {})
    field = field if isinstance(field, dict) else {}

    # Explicit write/stream operation metadata always overrides route-name hints
    # and contradictory read-only flags.
    if operation_type in {"mutation", "subscription", "write", "stateful", "action"}:
        return False

    explicit_read_only = (
        context.get("read_only") is True
        or context.get("x-read-only") is True
        or operation.get("read_only") is True
        or operation.get("x-read-only") is True
        or field.get("read_only") is True
        or operation_type in {"query", "read", "read_only", "readonly"}
    )
    if not require_explicit and context.get("assessment_read_only") is True:
        explicit_read_only = True
    if explicit_read_only:
        return True
    if require_explicit:
        return False

    hints = set(_READ_ONLY_ROUTE_HINTS)
    hints.update(
        str(item).strip().casefold()
        for item in extra_read_only_hints
        if str(item).strip()
    )
    return bool(_route_tokens(url).intersection(hints))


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


def _valid_xxe_oast_probe(body: str, expected_host: str) -> bool:
    """Accept only one external entity pointing at the explicitly generated OAST host."""
    body = str(body or "")
    expected_host = str(expected_host or "").strip().lower().rstrip(".")
    if not body or len(body) > 16_000 or not expected_host:
        return False
    if (
        len(re.findall(r"(?is)<!\s*DOCTYPE\b", body)) != 1
        or len(re.findall(r"(?is)<!\s*ENTITY\b", body)) != 1
        or re.search(r"(?is)<!\s*ENTITY\s+%", body)
        or not re.search(r"(?is)<!\s*ENTITY\s+esscan\s+SYSTEM", body)
    ):
        return False
    if not re.search(r"(?is)&esscan;", body):
        return False
    uris = re.findall(r"""(?i)https?://[^\s"'<>]+""", body)
    if len(uris) != 1:
        return False
    parsed_uri = urlparse(uris[0])
    if (
        parsed_uri.scheme.lower() != "https"
        or (parsed_uri.hostname or "").lower().rstrip(".") != expected_host
        or parsed_uri.username or parsed_uri.password
        or parsed_uri.port not in (None, 443)
    ):
        return False
    try:
        ipaddress.ip_address(expected_host)
        return False
    except ValueError:
        pass
    if _is_private_destination(uris[0]):
        return False
    return True


def _xss_dom_canary_nonce(value: str) -> str | None:
    """Accept one exact DOM-attribute canary; reject arbitrary event-handler code."""
    candidate = unquote(str(value or "")).strip()
    match = re.fullmatch(
        r"""(?is)<svg\s+xmlns="http://www\.w3\.org/2000/svg"\s+onload="document\.documentElement\.setAttribute\('data-esscan-xss','([a-f0-9]{16})'\)"></svg>""",
        candidate,
    )
    return match.group(1) if match else None


def check_safe_request(
    method: str,
    url: str,
    kwargs: dict | None = None,
    *,
    assessment_read_only: bool = False,
    assessment_probe_kind: str | None = None,
    assessment_oast_host: str | None = None,
    require_explicit_read_only: bool = False,
    assessment_read_only_explicit: bool = False,
) -> tuple[bool, str]:
    """Allow safe active assessment requests while rejecting clearly harmful probes."""
    method = str(method or "GET").upper()
    if method not in SAFE_METHODS:
        return False, "unsupported_or_stateful_http_method"

    kwargs = kwargs or {}
    # GET is not inherently read-only: older applications sometimes expose
    # logout/delete/reset/submit actions through query routes. Block those
    # explicit action segments before any scan module can send a probe.
    if _is_mutating_route(url):
        return False, "stateful_route_not_probeable_by_default"
    for parameter_name in ("params", "data", "json"):
        if _contains_mutating_action_field(kwargs.get(parameter_name)):
            return False, "stateful_operation_parameter_not_probeable"
    if has_method_override_headers(kwargs.get("headers")):
        return False, "stateful_operation_parameter_not_probeable"

    values = []
    xxe_oast_allowed = False
    xss_canary_nonce = None
    if assessment_probe_kind == "xss_dom_canary":
        if method != "GET" or _is_mutating_route(url):
            return False, "xss_dom_canary_requires_read_only_get"
    if assessment_probe_kind == "xxe_oast":
        if method != "POST":
            return False, "xxe_oast_requires_post"
        xxe_oast_allowed = _valid_xxe_oast_probe(
            str(kwargs.get("data", "")), assessment_oast_host or ""
        )
        if not xxe_oast_allowed:
            return False, "invalid_xxe_oast_canary"
    if method == "POST" and assessment_probe_kind != "xxe_oast":
        if require_explicit_read_only:
            if not assessment_read_only_explicit:
                return False, "post_requires_explicit_read_only_metadata"
        elif not _is_read_only_route(url, explicit=assessment_read_only):
            return False, "post_requires_read_only_contract"

    try:
        parsed_url = urlparse(str(url or ""))
        values.extend(value for _key, value in parse_qsl(parsed_url.query, keep_blank_values=True))
        values.append(unquote(parsed_url.path or ""))
    except (TypeError, ValueError):
        return False, "invalid_request_url"

    for key in ("params", "data", "json"):
        if key in kwargs:
            values.extend(_flatten(kwargs.get(key)))

    if assessment_probe_kind == "xss_dom_canary":
        canary_values = [
            _xss_dom_canary_nonce(value)
            for value in values
        ]
        xss_canary_nonce = next((nonce for nonce in canary_values if nonce), None)
        if not xss_canary_nonce:
            return False, "invalid_xss_dom_canary"

    for value in values:
        decoded = unquote(str(value or ""))
        for pattern in _BLOCKED_VALUE_PATTERNS:
            if xxe_oast_allowed and pattern.pattern == r"(?i)<!\s*(?:DOCTYPE|ENTITY)\b":
                continue
            if (
                xss_canary_nonce
                and pattern.pattern == r"(?i)\bon(?:error|load|click|mouseover|focus|input|submit)\s*="
                and _xss_dom_canary_nonce(decoded) == xss_canary_nonce
            ):
                continue
            if pattern.search(decoded):
                return False, "active_execution_or_extraction_probe"
        if _is_private_destination(decoded):
            return False, "internal_or_special_destination_probe"

    return True, "adaptive_read_only_probe"
