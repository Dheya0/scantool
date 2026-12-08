"""Persistent site intelligence: sanitized application graph and scan-to-scan memory.

Only structural metadata is retained. Request bodies, payloads, cookie values,
authorization headers, query values, and raw response bodies are never stored.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import db
from .models import Scan, SiteAsset, SiteProfile, SiteRelation, SiteTestMemory


_GRAPH_VERSION = 3
_MAX_NODES = 1800
_MAX_EDGES = 3600
_SENSITIVE_NAME = re.compile(
    r"(?i)(?:password|passwd|secret|token|authorization|credential|cookie|session|"
    r"api[_-]?key|private[_-]?key|signature|otp|totp|csrf|xsrf|email|phone|"
    r"address|ssn|dob|access[_-]?key)"
)
_UUID_SEGMENT = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_HEX_SECRET_SEGMENT = re.compile(r"(?i)^[0-9a-f]{32,}$")
_LONG_NUMERIC_SEGMENT = re.compile(r"^\d{7,}$")


_CRITICAL_ROUTE_MARKERS = {
    "identity_and_access": {
        "login", "signin", "logout", "signout", "oauth", "authorize",
        "authorization", "token", "session", "password", "reset", "forgot",
        "register", "signup", "mfa", "otp", "2fa", "sso", "saml", "oidc",
        "admin", "administrator", "user", "users", "role", "roles",
        "permission", "permissions", "privilege", "privileges", "acl",
        "access-control", "staff",
    },
    "financial_and_payment": {
        "payment", "payments", "checkout", "purchase", "cart", "refund",
        "transfer", "withdraw", "deposit", "payout", "wallet", "billing",
        "invoice", "invoices", "bank", "funds", "subscription",
    },
    "sensitive_data": {
        "export", "download", "backup", "report", "reports", "document",
        "documents", "file", "files", "record", "records", "customer",
        "customers", "client", "clients", "profile", "profiles", "account",
        "accounts",
    },
    "state_changing_action": {
        "delete", "remove", "destroy", "create", "update", "submit",
        "confirm", "approve", "revoke", "disable", "enable", "upload",
        "import", "invite", "cancel", "archive", "publish", "restore",
    },
}


def _classify_route_risk(path: str, method: str | None = None) -> dict:
    """Classify sensitive route semantics without treating a route name as proof of a bug."""
    decoded = unquote(str(path or "")).casefold()
    tokens = {
        token for token in re.split(r"[/_.\\-]+", decoded)
        if token and token not in {"api", "v1", "v2", "v3"}
    }
    matched = {
        category: sorted(tokens.intersection(markers))
        for category, markers in _CRITICAL_ROUTE_MARKERS.items()
        if tokens.intersection(markers)
    }
    if not matched:
        return {
            "route_risk": "standard",
            "route_risk_categories": [],
            "route_risk_signals": [],
            "operator_review_required": False,
            "active_test_policy": "standard_non_destructive_profile",
        }

    critical_categories = {"identity_and_access", "financial_and_payment", "sensitive_data"}
    critical = bool(critical_categories.intersection(matched))
    method = str(method or "").upper()
    # No route name or HTTP verb alone is treated as evidence that an operation is safe.
    # Critical flows are inventoried and queued for a suitable authorized test profile.
    return {
        "route_risk": "critical" if critical else "high",
        "route_risk_categories": sorted(matched),
        "route_risk_signals": sorted({token for values in matched.values() for token in values})[:24],
        "operator_review_required": True,
        "active_test_policy": (
            "manual_approval_and_non_destructive_profile"
            if critical else "read_only_metadata_required"
        ),
        "observed_method": method or None,
    }


def _now():
    return datetime.now(timezone.utc)


def _is_due(value, now=None) -> bool:
    if value is None:
        return True
    now = now or _now()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value <= now


def _hash(value) -> str:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _normalise_host(value: str) -> str:
    host = str(value or "").strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def _origin_parts(target_url: str):
    parsed = urlsplit(str(target_url or ""))
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Site intelligence requires an HTTP(S) target URL.")
    host = _normalise_host(parsed.hostname)
    if not host or parsed.username is not None or parsed.password is not None:
        raise ValueError("Target origin is invalid for site intelligence.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target port is invalid.") from exc
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme in {"https", "wss"} else 80
    netloc = host if not port or port == default_port else f"{host}:{port}"
    return f"{scheme}://{netloc}", host, scheme, port or default_port


def _scope_hosts(target_url: str, options: dict):
    origin, target_host, _scheme, _port = _origin_parts(target_url)
    raw = options.get("scope_domains", []) if isinstance(options, dict) else []
    if isinstance(raw, str):
        values = re.split(r"[,;\s]+", raw)
    elif isinstance(raw, (list, tuple, set)):
        values = list(raw)
    else:
        values = []
    hosts = {target_host}
    for value in values:
        candidate = str(value or "").strip()
        if not candidate:
            continue
        parsed = urlsplit(candidate if "://" in candidate else "//" + candidate)
        host = _normalise_host(parsed.hostname or "")
        if host:
            hosts.add(host)
    return origin, target_host, hosts


def _scope_ports(target_url: str, options: dict) -> set[int]:
    parsed = urlsplit(str(target_url or ""))
    default_port = 443 if parsed.scheme.lower() in {"https", "wss"} else 80
    try:
        target_port = parsed.port or default_port
    except ValueError:
        target_port = default_port
    allowed = {80, 443, int(target_port)}
    raw = options.get("scope_ports", []) if isinstance(options, dict) else []
    if isinstance(raw, str):
        values = re.split(r"[,;\s]+", raw)
    elif isinstance(raw, (list, tuple, set)):
        values = list(raw)
    else:
        values = []
    for value in values:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            allowed.add(port)
    return allowed


def site_profile_identity(owner_id: int, target_url: str, options: dict | None = None):
    """Build a tenant- and scope-specific, stable profile identity."""
    options = options or {}
    origin, _target_host, hosts = _scope_hosts(target_url, options)
    raw_ports = options.get("scope_ports", [])
    if isinstance(raw_ports, str):
        raw_ports = re.split(r"[,;\s]+", raw_ports.strip())
    if not isinstance(raw_ports, (list, tuple, set)):
        raw_ports = []
    ports = sorted({
        int(port) for port in raw_ports
        if str(port).strip().isdigit() and 1 <= int(port) <= 65535
    })
    scope_signature = {
        "hosts": sorted(hosts),
        "ports": ports,
        "port_scan_authorized": bool(options.get("port_scan_authorized", False)),
    }
    scope_fingerprint = _hash(scope_signature)
    profile_key = _hash(f"{int(owner_id)}|{origin}|{scope_fingerprint}")
    return {
        "profile_key": profile_key,
        "canonical_origin": origin,
        "scope_fingerprint": scope_fingerprint,
        "scope_hosts": hosts,
    }


def _host_in_scope(host: str, allowed_hosts: set[str]) -> bool:
    normal = _normalise_host(host)
    return bool(normal) and any(
        normal == approved or normal.endswith("." + approved)
        for approved in allowed_hosts
    )


def _safe_path(path: str) -> str:
    """Keep route shape while removing obvious identifiers and secret path segments."""
    raw_parts = str(path or "/").split("/")
    safe_parts = []
    redact_next = False
    for raw_part in raw_parts:
        segment = unquote(raw_part or "")
        lowered = segment.casefold()
        if redact_next:
            safe_parts.append("{redacted}")
            redact_next = False
            continue
        if _SENSITIVE_NAME.search(lowered):
            safe_parts.append("{sensitive}")
            redact_next = True
        elif _UUID_SEGMENT.fullmatch(segment):
            safe_parts.append("{uuid}")
        elif _HEX_SECRET_SEGMENT.fullmatch(segment) or len(segment) > 80:
            safe_parts.append("{redacted}")
        elif _LONG_NUMERIC_SEGMENT.fullmatch(segment):
            safe_parts.append("{id}")
        else:
            safe_parts.append(segment[:120])
    result = "/".join(safe_parts)
    return result or "/"


def sanitise_url(
    url: str,
    target_url: str,
    allowed_hosts: set[str],
    allowed_ports: set[int] | None = None,
):
    """Return a scope-checked URL with query values, credentials and fragments removed."""
    if not isinstance(url, str) or not url or len(url) > 4096:
        return None
    absolute = urljoin(target_url, url)
    parsed = urlsplit(absolute)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"} or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = _normalise_host(parsed.hostname)
    if not _host_in_scope(host, allowed_hosts):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme in {"https", "wss"} else 80
    effective_port = port or default_port
    if allowed_ports is not None and effective_port not in allowed_ports:
        return None
    netloc = host if effective_port == default_port else f"{host}:{effective_port}"
    path = _safe_path(parsed.path)
    locator = urlunsplit((scheme, netloc, path, "", ""))
    query_names = sorted({
        key[:80] for key, _value in parse_qsl(parsed.query, keep_blank_values=True)
        if key and not _SENSITIVE_NAME.search(key)
    })
    return {
        "locator": locator,
        "origin": f"{scheme}://{netloc}",
        "host": host,
        "path": path,
        "query_parameter_names": query_names[:60],
    }


def _items(value):
    if isinstance(value, (set, list, tuple)):
        return list(value)
    return []


def _technology_records(context: dict):
    records = {}
    raw = context.get("technologies", {})
    if isinstance(raw, dict):
        for name, value in raw.items():
            records[str(name)] = value
    inventory = context.get("technology_inventory", {})
    if isinstance(inventory, dict):
        technologies = inventory.get("technologies", {})
        if isinstance(technologies, dict):
            for name, value in technologies.items():
                records[str(name)] = value
    return records


def build_application_graph(target_url: str, options: dict, results: dict):
    """Build a bounded, scope-checked graph from sanitized discovery metadata only."""
    results = results if isinstance(results, dict) else {}
    context = results.get("context", {})
    context = context if isinstance(context, dict) else {}
    origin, _target_host, allowed_hosts = _scope_hosts(target_url, options or {})
    allowed_ports = _scope_ports(target_url, options or {})

    def safe_url(url):
        return sanitise_url(url, target_url, allowed_hosts, allowed_ports)

    nodes = {}
    edges = {}
    graph_limits = {
        "nodes_omitted": 0,
        "edges_omitted": 0,
        "edges_missing_endpoint": 0,
    }

    def add_node(asset_type, locator, label, attributes=None):
        safe_attributes = dict(attributes) if isinstance(attributes, dict) else {}
        identity = f"{asset_type}|{locator}"
        key = _hash(identity)
        existing = nodes.get(key)
        if existing:
            existing["attributes"].update(safe_attributes)
            existing["fingerprint"] = _hash({
                "type": existing["type"],
                "locator": existing["locator"],
                "attributes": existing["attributes"],
            })
            return key
        if len(nodes) >= _MAX_NODES:
            graph_limits["nodes_omitted"] += 1
            return None
        fingerprint = _hash({
            "type": asset_type,
            "locator": locator,
            "attributes": safe_attributes,
        })
        nodes[key] = {
            "id": key[:16],
            "key": key,
            "type": asset_type,
            "label": str(label or asset_type)[:140],
            "locator": str(locator or "")[:2048],
            "fingerprint": fingerprint,
            "attributes": safe_attributes,
        }
        return key

    def add_edge(source, target, relation_type, attributes=None):
        if not source or not target:
            if source or target:
                graph_limits["edges_missing_endpoint"] += 1
            return
        if source == target:
            return
        identity = f"{source}|{relation_type}|{target}"
        key = _hash(identity)
        safe_attributes = dict(attributes) if isinstance(attributes, dict) else {}
        existing = edges.get(key)
        if existing:
            existing["attributes"].update(safe_attributes)
            return
        if source not in nodes or target not in nodes:
            graph_limits["edges_missing_endpoint"] += 1
            return
        if len(edges) >= _MAX_EDGES:
            graph_limits["edges_omitted"] += 1
            return
        edges[key] = {
            "id": key[:16],
            "key": key,
            "source": source[:16],
            "source_key": source,
            "target": target[:16],
            "target_key": target,
            "type": relation_type,
            "attributes": safe_attributes,
        }

    site_key = add_node("site", origin, origin, {"origin": origin})
    root_host = urlsplit(origin).hostname or ""
    host_key = add_node("host", root_host, root_host, {"in_scope": True})
    add_edge(site_key, host_key, "contains")
    host_nodes = {root_host: host_key}

    def get_host_node(host):
        host = _normalise_host(host)
        if host not in host_nodes:
            key = add_node("host", host, host, {"in_scope": True})
            host_nodes[host] = key
            add_edge(site_key, key, "contains")
        return host_nodes.get(host)

    def attach_endpoint(host, path, endpoint_key, relation_type):
        """Create path-prefix nodes so routes form a navigable hierarchy."""
        parent_key = get_host_node(host)
        parts = [part for part in str(path or "/").strip("/").split("/") if part]
        if len(parts) > 1:
            for index in range(1, len(parts)):
                prefix = "/" + "/".join(parts[:index])
                group_key = add_node(
                    "route_group",
                    f"{host}|{prefix}",
                    prefix,
                    {"host": host, "segment_depth": index},
                )
                add_edge(parent_key, group_key, "contains")
                parent_key = group_key
        add_edge(parent_key, endpoint_key, relation_type)

    endpoint_nodes = {}
    sources = (
        ("urls_found", "route", "crawler"),
        ("interesting_paths", "route", "path_inventory"),
        ("js_endpoints", "api_endpoint", "javascript"),
        ("apis_found", "api_endpoint", "api_discovery"),
    )
    discovered_urls = []
    for field, asset_type, source in sources:
        raw_values = context.get(field, [])
        if isinstance(raw_values, str):
            raw_values = [raw_values]
        discovered_urls.extend((value, asset_type, source) for value in _items(raw_values))

    for raw_url, asset_type, source in discovered_urls:
        safe = safe_url(str(raw_url))
        if not safe:
            continue
        attributes = {
            "host": safe["host"],
            "source": source,
            "query_parameter_names": safe["query_parameter_names"],
            **_classify_route_risk(safe["path"]),
        }
        key = add_node(asset_type, safe["locator"], safe["path"], attributes)
        if key:
            endpoint_nodes[safe["locator"]] = key
            attach_endpoint(safe["host"], safe["path"], key, "exposes")

    # Browser telemetry contributes route/protocol evidence, never request values.
    observations = _items(context.get("browser_network_observations", []))
    for item in observations[:1000]:
        if not isinstance(item, dict):
            continue
        safe = safe_url(str(item.get("url", "")))
        if not safe:
            continue
        protocol = str(item.get("protocol", "http_api")).lower()[:40]
        resource_type = str(item.get("resource_type", ""))[:30]
        asset_type = "websocket_endpoint" if protocol == "websocket" else (
            "event_stream" if protocol in {"server_sent_events", "sse"} else "api_endpoint"
        )
        observed_method = str(item.get("method", "GET")).upper()[:12]
        attributes = {
            "protocol": protocol,
            "resource_type": resource_type,
            "method": observed_method,
            "response_status": int(item.get("response_status") or 0),
            "response_mime_type": str(item.get("response_mime_type", ""))[:100],
            "request_content_type": str(item.get("request_content_type", ""))[:100],
            **_classify_route_risk(safe["path"], observed_method),
        }
        key = add_node(asset_type, safe["locator"], safe["path"], attributes)
        if key:
            endpoint_nodes[safe["locator"]] = key
            attach_endpoint(safe["host"], safe["path"], key, "communicates_with")

    # Forms are structural assets: only field names/types and HTTP methods are retained.
    for form in _items(context.get("forms_found", []))[:500]:
        if not isinstance(form, dict):
            continue
        safe = safe_url(str(form.get("url", "")))
        if not safe:
            continue
        fields = []
        for field in _items(form.get("inputs", []))[:100]:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name", ""))[:100]
            if not name or _SENSITIVE_NAME.search(name):
                continue
            field_record = {
                "name": name,
                "type": str(field.get("type", "unknown"))[:40],
                "location": str(field.get("in", "body"))[:20],
            }
            raw_json_path = field.get("json_path")
            if isinstance(raw_json_path, (list, tuple)) and 0 < len(raw_json_path) <= 16:
                safe_json_path = []
                valid_json_path = True
                for part in raw_json_path:
                    if isinstance(part, bool) or not isinstance(part, (str, int)):
                        valid_json_path = False
                        break
                    part_text = str(part)
                    if not part_text or len(part_text) > 100 or _SENSITIVE_NAME.search(part_text):
                        valid_json_path = False
                        break
                    safe_json_path.append(part)
                if valid_json_path:
                    field_record["json_path"] = safe_json_path
            fields.append(field_record)
        method = str(form.get("method", "GET")).upper()[:12]
        operation = form.get("operation", {})
        operation = operation if isinstance(operation, dict) else {}
        operation_type = str(
            form.get("operation_type")
            or form.get("graphql_operation")
            or operation.get("operation_type")
            or operation.get("type")
            or ""
        ).strip().casefold()[:32]
        explicit_read_only = (
            form.get("read_only") is True
            or form.get("x-read-only") is True
            or operation.get("read_only") is True
            or operation.get("x-read-only") is True
            or operation_type in {"query", "read", "read_only", "readonly"}
        )
        raw_content_type = str(form.get("content_type") or "").casefold()
        raw_body_content_type = str(form.get("body_content_type") or "").strip()[:100]
        if raw_body_content_type and not re.fullmatch(
            r"[A-Za-z0-9!#        raw_body_content_type = str(form.get("body_content_type") or "")[:100]
        if "json" in raw_content_type or "json" in raw_body_content_type.casefold():^_.+-]+/[A-Za-z0-9!#        raw_body_content_type = str(form.get("body_content_type") or "")[:100]
        if "json" in raw_content_type or "json" in raw_body_content_type.casefold():^_.+-]+(?:\\s*;\\s*charset=[A-Za-z0-9._-]+)?",
            raw_body_content_type,
            re.IGNORECASE,
        ):
            raw_body_content_type = ""
        if "json" in raw_content_type or "json" in raw_body_content_type.casefold():
            content_kind = "json"
        elif "xml" in raw_content_type or "xml" in raw_body_content_type.casefold():
            content_kind = "xml"
        else:
            content_kind = "form"
        risk = _classify_route_risk(safe["path"], method)
        endpoint_key = endpoint_nodes.get(safe["locator"])
        if not endpoint_key:
            endpoint_key = add_node(
                "api_endpoint",
                safe["locator"],
                safe["path"],
                {
                    "host": safe["host"],
                    "source": "form_or_operation_inventory",
                    "query_parameter_names": safe["query_parameter_names"],
                    **risk,
                },
            )
            if endpoint_key:
                endpoint_nodes[safe["locator"]] = endpoint_key
                attach_endpoint(safe["host"], safe["path"], endpoint_key, "exposes")
        form_locator = f"{safe['locator']}|{method}|{_hash(fields)}"
        form_key = add_node("form", form_locator, f"{method} {safe['path']}", {
            "method": method,
            "field_count": len(fields),
            "fields": fields,
            "content_type": content_kind,
            "body_content_type": raw_body_content_type,
            "operation_type": operation_type,
            "operation_id": str(form.get("operation_id") or operation.get("operationId") or "")[:120],
            "read_only": bool(explicit_read_only),
            "source": str(form.get("source", ""))[:40],
            **risk,
        })
        if endpoint_key:
            add_edge(endpoint_key, form_key, "accepts_input", {"method": method})

    # Explicitly authorized open TCP ports are mapped as host assets. They are
    # never inferred from a port number and are not probed by this graph builder.
    legacy_technologies = context.get("technologies", {})
    if isinstance(legacy_technologies, dict):
        raw_open_ports = legacy_technologies.get("open_ports", [])
        if isinstance(raw_open_ports, (list, tuple, set)):
            for raw_port in sorted(raw_open_ports, key=lambda value: str(value))[:64]:
                try:
                    port = int(raw_port)
                except (TypeError, ValueError):
                    continue
                if not 1 <= port <= 65535:
                    continue
                port_key = add_node(
                    "network_port",
                    f"{root_host}:tcp:{port}",
                    f"TCP {port}",
                    {"port": port, "transport": "tcp", "operator_authorized": True},
                )
                add_edge(host_key, port_key, "exposes_port", {
                    "discovered_by": "authorized_port_scan",
                })

    # Modern reconnaissance contributes identity-provider and contract nodes.
    # External IdP hosts are represented as metadata only; the mapper never
    # connects to them unless independently included in the approved scan scope.
    modern = context.get("modern_attack_surface_inventory", {})
    modern = modern if isinstance(modern, dict) else {}
    for identity in _items(modern.get("identity_metadata", []))[:50]:
        if not isinstance(identity, dict):
            continue
        issuer = str(identity.get("issuer", "")).strip()
        issuer_parsed = urlsplit(issuer)
        issuer_scheme = issuer_parsed.scheme.lower()
        issuer_host = _normalise_host(issuer_parsed.hostname or "")
        if issuer_scheme not in {"http", "https"} or not issuer_host:
            continue
        issuer_origin = f"{issuer_scheme}://{issuer_host}"
        in_scope = _host_in_scope(issuer_host, allowed_hosts)
        identity_key = add_node("identity_provider", issuer_origin, issuer_host, {
            "issuer_origin": issuer_origin,
            "in_scope": in_scope,
            "authorization_endpoint_present": bool(identity.get("authorization_endpoint_present")),
            "jwks_uri_present": bool(identity.get("jwks_uri_present")),
        })
        add_edge(site_key, identity_key, "federates_with", {
            "external_dependency": not in_scope,
            "network_interaction_attempted": False,
        })

    for contract in _items(modern.get("api_documentation", []))[:100]:
        if not isinstance(contract, dict):
            continue
        safe = safe_url(str(contract.get("url", "")))
        if not safe:
            continue
        kind = str(contract.get("kind", "api_contract"))[:40]
        contract_key = add_node("api_contract", safe["locator"], kind, {
            "contract_kind": kind,
            "content_type": str(contract.get("content_type", ""))[:80],
        })
        add_edge(get_host_node(safe["host"]), contract_key, "documents_api")

    for source_map in _items(modern.get("source_maps", []))[:100]:
        if not isinstance(source_map, dict):
            continue
        safe = safe_url(str(source_map.get("url", "")))
        if not safe:
            continue
        map_key = add_node("static_asset", safe["locator"], safe["path"], {
            "asset_kind": "source_map",
            "embedded_source_count": int(source_map.get("embedded_source_count", 0) or 0),
        })
        add_edge(get_host_node(safe["host"]), map_key, "serves_asset")

    # GraphQL schemas are retained as structural metadata only: endpoint,
    # type names/kinds, and non-sensitive field names. Values, descriptions,
    # query text, argument defaults and variables are intentionally excluded.
    for schema_record in _items(context.get("graphql_schema_inventory", []))[:8]:
        if not isinstance(schema_record, dict):
            continue
        safe = safe_url(str(schema_record.get("url", "")))
        if not safe:
            continue
        endpoint_key = endpoint_nodes.get(safe["locator"])
        if not endpoint_key:
            endpoint_key = add_node(
                "api_endpoint", safe["locator"], safe["path"],
                {"host": safe["host"], "protocol": "graphql"},
            )
            endpoint_nodes[safe["locator"]] = endpoint_key
            attach_endpoint(safe["host"], safe["path"], endpoint_key, "exposes")
        for type_record in _items(schema_record.get("types", []))[:120]:
            if not isinstance(type_record, dict):
                continue
            type_name = str(type_record.get("name", ""))[:120]
            if not type_name or type_name.startswith("__") or _SENSITIVE_NAME.search(type_name):
                continue
            type_kind = str(type_record.get("kind", ""))[:32]
            type_key = add_node(
                "api_type",
                f"{safe['locator']}|type:{type_name}",
                type_name,
                {"kind": type_kind, "protocol": "graphql"},
            )
            add_edge(endpoint_key, type_key, "defines_type")
            for field_name in _items(type_record.get("fields", []))[:80]:
                field_name = str(field_name)[:100]
                if (
                    not field_name
                    or field_name.startswith("__")
                    or _SENSITIVE_NAME.search(field_name)
                ):
                    continue
                field_key = add_node(
                    "api_field",
                    f"{safe['locator']}|type:{type_name}|field:{field_name}",
                    field_name,
                    {"parent_type": type_name, "protocol": "graphql"},
                )
                add_edge(type_key, field_key, "defines_field")

    # Contract inventory contributes typed operation and asynchronous channel nodes.
    surface_inventory = context.get("universal_application_surface", {})
    surface_inventory = surface_inventory if isinstance(surface_inventory, dict) else {}
    contracts = surface_inventory.get("contracts", {})
    contracts = contracts if isinstance(contracts, dict) else {}
    for contract_kind in ("wsdl", "wadl"):
        for contract in _items(contracts.get(contract_kind, []))[:80]:
            if not isinstance(contract, dict):
                continue
            for operation in _items(contract.get("operations", []))[:250]:
                if not isinstance(operation, dict):
                    continue
                safe = safe_url(str(operation.get("endpoint", "")))
                if not safe:
                    continue
                method = str(operation.get("method", operation.get("protocol", ""))).upper()[:16]
                operation_name = str(operation.get("name") or "operation")[:120]
                operation_key = add_node(
                    "api_operation",
                    f"{safe['locator']}|{method}|{operation_name}",
                    f"{method} {operation_name}".strip(),
                    {
                        "method": method,
                        "protocol": contract_kind,
                        "soap_action_present": bool(operation.get("soap_action_present")),
                    },
                )
                endpoint_key = endpoint_nodes.get(safe["locator"])
                if not endpoint_key:
                    endpoint_key = add_node(
                        "api_endpoint", safe["locator"], safe["path"],
                        {"host": safe["host"], "contract": contract_kind},
                    )
                    endpoint_nodes[safe["locator"]] = endpoint_key
                    attach_endpoint(safe["host"], safe["path"], endpoint_key, "exposes")
                add_edge(endpoint_key, operation_key, "supports_operation")

    for contract in _items(contracts.get("asyncapi", []))[:50]:
        if not isinstance(contract, dict):
            continue
        for server in _items(contract.get("servers", []))[:40]:
            if not isinstance(server, dict) or server.get("scope_status") != "declared_scope":
                continue
            host = _normalise_host(str(server.get("host", "")))
            try:
                port = int(server.get("port")) if server.get("port") is not None else None
            except (TypeError, ValueError):
                port = None
            if not host or not _host_in_scope(host, allowed_hosts):
                continue
            protocol = str(server.get("protocol", ""))[:32].lower()
            server_locator = f"{protocol}://{host}" + (f":{port}" if port else "")
            server_key = add_node(
                "messaging_server", server_locator, str(server.get("name") or host)[:100],
                {"protocol": protocol, "host": host, "port": port, "scope_status": "declared_scope"},
            )
            add_edge(site_key, server_key, "uses_messaging_server")
        for channel in _items(contract.get("channels", []))[:200]:
            if not isinstance(channel, dict):
                continue
            channel_name = str(channel.get("name", ""))[:180]
            if not channel_name:
                continue
            channel_key = add_node("message_channel", channel_name, channel_name, {
                "operations": sorted({
                    str(item)[:24] for item in _items(channel.get("operations", []))
                    if item
                }),
                "message_names": [
                    str(item)[:100] for item in _items(channel.get("message_names", []))[:20]
                    if item
                ],
            })
            add_edge(site_key, channel_key, "contains_channel")

    # RPC/gRPC protocol observations are already value-redacted by their
    # inventory adapters. Map endpoints, method names, parameter names/types,
    # and transport framing metadata only; never persist message bodies.
    rpc_inventory = context.get("protocol_message_inventory", {})
    rpc_inventory = rpc_inventory if isinstance(rpc_inventory, dict) else {}
    for observation in _items(rpc_inventory.get("observations", []))[:300]:
        if not isinstance(observation, dict):
            continue
        protocol = str(observation.get("protocol", "unknown")).lower()[:40]
        endpoint_path = str(observation.get("endpoint_path", ""))[:2048]
        safe = safe_url(endpoint_path)
        if not safe:
            continue
        endpoint_key = endpoint_nodes.get(safe["locator"])
        if not endpoint_key:
            endpoint_key = add_node(
                "rpc_endpoint",
                safe["locator"],
                safe["path"],
                {
                    "host": safe["host"],
                    "protocol": protocol,
                    "http_method": str(observation.get("http_method", ""))[:12].upper(),
                    "http_status": int(observation.get("http_status") or 0),
                    "transport": str(observation.get("transport", ""))[:40],
                    "frame_count": int(observation.get("frame_count") or 0),
                    "data_frame_count": int(observation.get("data_frame_count") or 0),
                    "compressed_frame_count": int(observation.get("compressed_frame_count") or 0),
                    "trailer_field_names": [
                        str(name)[:80] for name in _items(observation.get("trailer_field_names", []))[:30]
                        if name and not _SENSITIVE_NAME.search(str(name))
                    ],
                },
            )
            endpoint_nodes[safe["locator"]] = endpoint_key
            attach_endpoint(safe["host"], safe["path"], endpoint_key, "exposes_rpc")

        messages = _items(observation.get("messages", []))
        if not messages and (observation.get("method") or observation.get("message_kind")):
            messages = [observation]
        for message in messages[:20]:
            if not isinstance(message, dict):
                continue
            method_name = str(message.get("method") or message.get("message_kind") or "message")[:120]
            if _SENSITIVE_NAME.search(method_name):
                continue
            method_key = add_node(
                "rpc_method",
                f"{safe['locator']}|{protocol}|{method_name}",
                method_name,
                {
                    "protocol": protocol,
                    "direction": str(message.get("direction") or observation.get("direction") or "")[:20],
                },
            )
            add_edge(endpoint_key, method_key, "supports_rpc_method")
            for parameter_name in _items(message.get("parameter_names", []))[:50]:
                parameter_name = str(parameter_name)[:120]
                if not parameter_name or _SENSITIVE_NAME.search(parameter_name):
                    continue
                field_key = add_node(
                    "rpc_field",
                    f"{safe['locator']}|{method_name}|{parameter_name}",
                    parameter_name,
                    {"protocol": protocol, "parent_method": method_name},
                )
                add_edge(method_key, field_key, "accepts_parameter")
            for parameter_type in _items(message.get("parameter_types", []))[:30]:
                parameter_type = str(parameter_type)[:60]
                if not parameter_type or _SENSITIVE_NAME.search(parameter_type):
                    continue
                type_key = add_node(
                    "rpc_type",
                    f"{safe['locator']}|{method_name}|{parameter_type}",
                    parameter_type,
                    {"protocol": protocol, "parent_method": method_name},
                )
                add_edge(method_key, type_key, "uses_parameter_type")

    # Technology nodes store names/version labels only, never header or HTML evidence.
    for name, raw_value in list(_technology_records(context).items())[:100]:
        if not name or name.casefold() == "open_ports" or _SENSITIVE_NAME.search(name):
            continue
        version = ""
        category = "technology"
        confidence = None
        if isinstance(raw_value, str):
            version = raw_value[:60]
        elif isinstance(raw_value, dict):
            version = str(raw_value.get("version", ""))[:60]
            category = str(raw_value.get("category", category))[:40]
            try:
                confidence = round(float(raw_value.get("confidence")), 3)
            except (TypeError, ValueError):
                confidence = None
        key = add_node("technology", name.casefold(), name[:100], {
            "version": version,
            "category": category,
            "confidence": confidence,
        })
        add_edge(site_key, key, "uses_technology")

    surface = context.get("surface_routing_plan", {})
    surface = surface if isinstance(surface, dict) else {}
    protocols = surface.get("detected_protocols", [])
    for protocol in sorted({str(item).lower()[:40] for item in _items(protocols) if item}):
        key = add_node("protocol", protocol, protocol.upper(), {"protocol": protocol})
        add_edge(site_key, key, "speaks_protocol")

    workflow_inventory = context.get("business_logic_workflow_inventory", [])
    for workflow in _items(workflow_inventory)[:100]:
        if not isinstance(workflow, dict):
            continue
        label = str(workflow.get("workflow_name") or workflow.get("workflow_file") or "workflow")[:120]
        key = add_node("workflow", _hash(label), label, {
            "endpoint_count": len(_items(workflow.get("endpoint_steps", []))),
            "invariant_count": len(_items(workflow.get("business_invariants_detected", []))),
            "contains_stateful_steps": bool(workflow.get("contains_state_changing_steps")),
        })
        add_edge(site_key, key, "contains_workflow")
        for step in _items(workflow.get("endpoint_steps", []))[:30]:
            if not isinstance(step, dict):
                continue
            safe = safe_url(str(step.get("url") or step.get("path") or ""))
            if safe and safe["locator"] in endpoint_nodes:
                add_edge(key, endpoint_nodes[safe["locator"]], "uses_endpoint")

    # Findings become graph nodes with metadata only; proof strings/payloads are excluded.
    for finding in _items(results.get("vulnerabilities", []))[:500]:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence", {})
        evidence = evidence if isinstance(evidence, dict) else {}
        safe = safe_url(str(evidence.get("url") or evidence.get("vulnerable_url") or ""))
        locator = safe["locator"] if safe else origin
        severity = str(finding.get("severity", "Info"))[:20]
        cwe = str(finding.get("cwe") or "")[:20]
        name = str(finding.get("name") or "Finding")[:120]
        confidence = None
        try:
            confidence = round(float(finding.get("confidence")), 3)
        except (TypeError, ValueError):
            pass
        key = add_node("finding", f"{locator}|{cwe}|{name}", name, {
            "severity": severity,
            "cwe": cwe,
            "confidence": confidence,
            "endpoint_locator": locator,
        })
        endpoint_key = endpoint_nodes.get(locator, site_key)
        add_edge(endpoint_key, key, "has_finding")

    node_list = sorted(nodes.values(), key=lambda item: (item["type"], item["label"].casefold()))
    edge_list = sorted(edges.values(), key=lambda item: (item["type"], item["source"], item["target"]))
    # Finding nodes are observations produced by testing, not part of the
    # application's structural surface. Excluding them keeps a stable target
    # fingerprint across scans when the topology itself has not changed.
    surface_nodes = [item for item in node_list if item["type"] != "finding"]
    surface_keys = {item["key"] for item in surface_nodes}
    surface_edges = [
        item for item in edge_list
        if item["source_key"] in surface_keys and item["target_key"] in surface_keys
    ]
    graph_fingerprint = _hash({
        "version": _GRAPH_VERSION,
        "nodes": [(item["key"], item["fingerprint"]) for item in surface_nodes],
        "edges": [(item["key"], _hash(item["attributes"])) for item in surface_edges],
    })
    full_graph_fingerprint = _hash({
        "surface": graph_fingerprint,
        "finding_nodes": [(item["key"], item["fingerprint"]) for item in node_list if item["type"] == "finding"],
    })
    counts = {}
    for item in node_list:
        counts[item["type"]] = counts.get(item["type"], 0) + 1
    risk_nodes = [
        item for item in node_list
        if item.get("attributes", {}).get("route_risk") in {"critical", "high"}
    ]
    critical_route_count = sum(
        1 for item in risk_nodes if item.get("attributes", {}).get("route_risk") == "critical"
    )
    high_risk_route_count = sum(
        1 for item in risk_nodes if item.get("attributes", {}).get("route_risk") == "high"
    )
    critical_route_inventory = [
        {
            "type": item["type"],
            "label": item["label"],
            "locator": item["locator"],
            "risk": item.get("attributes", {}).get("route_risk"),
            "categories": item.get("attributes", {}).get("route_risk_categories", []),
            "signals": item.get("attributes", {}).get("route_risk_signals", []),
            "method": item.get("attributes", {}).get("method") or item.get("attributes", {}).get("observed_method"),
            "active_test_policy": item.get("attributes", {}).get("active_test_policy"),
        }
        for item in risk_nodes[:250]
    ]
    return {
        "version": _GRAPH_VERSION,
        "origin": origin,
        "fingerprint": graph_fingerprint,
        "full_fingerprint": full_graph_fingerprint,
        "nodes": node_list,
        "edges": edge_list,
        "completeness": {
            "complete": not any(graph_limits.values()),
            "limits": {"max_nodes": _MAX_NODES, "max_edges": _MAX_EDGES},
            "omitted": dict(graph_limits),
        },
        "critical_route_inventory": critical_route_inventory,
        "summary": {
            "critical_routes": critical_route_count,
            "high_risk_routes": high_risk_route_count,
            "node_count": len(node_list),
            "edge_count": len(edge_list),
            "counts_by_type": counts,
            "protocols": sorted({item["label"] for item in node_list if item["type"] == "protocol"}),
            "technologies": sum(1 for item in node_list if item["type"] == "technology"),
            "endpoints": sum(1 for item in node_list if item["type"] in {"route", "api_endpoint", "websocket_endpoint", "event_stream"}),
            "network_ports": sum(1 for item in node_list if item["type"] == "network_port"),
            "identity_providers": sum(1 for item in node_list if item["type"] == "identity_provider"),
            "api_contracts": sum(1 for item in node_list if item["type"] == "api_contract"),
            "api_types": sum(1 for item in node_list if item["type"] == "api_type"),
            "api_fields": sum(1 for item in node_list if item["type"] == "api_field"),
            "api_operations": sum(1 for item in node_list if item["type"] == "api_operation"),
            "message_channels": sum(1 for item in node_list if item["type"] == "message_channel"),
            "messaging_servers": sum(1 for item in node_list if item["type"] == "messaging_server"),
            "rpc_endpoints": sum(1 for item in node_list if item["type"] == "rpc_endpoint"),
            "rpc_methods": sum(1 for item in node_list if item["type"] == "rpc_method"),
            "rpc_fields": sum(1 for item in node_list if item["type"] == "rpc_field"),
            "rpc_types": sum(1 for item in node_list if item["type"] == "rpc_type"),
            "findings": sum(1 for item in node_list if item["type"] == "finding"),
        },
    }


def load_site_baseline(owner_id: int, target_url: str, options: dict | None = None):
    """Load only the calling tenant's prior site state; no global cross-tenant learning."""
    identity = site_profile_identity(owner_id, target_url, options or {})
    profile = db.session.execute(
        select(SiteProfile).where(
            SiteProfile.owner_id == int(owner_id),
            SiteProfile.profile_key == identity["profile_key"],
        )
    ).scalar_one_or_none()
    if profile is None:
        return {
            "exists": False,
            "profile_id": None,
            "scan_count": 0,
            "strategy": "baseline_full_discovery",
            "due_modules": [],
            "asset_fingerprints": {},
        }

    graph = {}
    try:
        graph = json.loads(profile.graph_json or "{}")
    except (TypeError, ValueError):
        graph = {}
    assets = db.session.execute(
        select(SiteAsset).where(SiteAsset.profile_id == profile.id)
    ).scalars().all()
    memories = db.session.execute(
        select(SiteTestMemory).where(SiteTestMemory.profile_id == profile.id)
    ).scalars().all()
    now = _now()
    due_modules = sorted({
        item.module_name for item in memories
        if item.memory_type == "module_execution"
        and item.module_name
        and _is_due(item.next_review_at, now)
    })
    finding_memories = [
        item for item in memories
        if item.memory_type == "finding" and item.result_state in {"confirmed", "candidate"}
    ]
    return {
        "exists": True,
        "profile_id": profile.id,
        "profile_key": profile.profile_key,
        "canonical_origin": profile.canonical_origin,
        "scan_count": int(profile.scan_count or 0),
        "last_scan_at": profile.last_scan_at.isoformat() if profile.last_scan_at else None,
        "previous_graph_fingerprint": profile.graph_fingerprint,
        "previous_graph_summary": (graph.get("summary", {}) if isinstance(graph, dict) else {}),
        "due_modules": due_modules,
        "module_memories": {
            item.module_name: {
                "result_state": item.result_state,
                "target_fingerprint": item.target_fingerprint,
                "next_review_at": item.next_review_at.isoformat() if item.next_review_at else None,
                "last_tested_at": item.last_seen.isoformat() if item.last_seen else None,
            }
            for item in memories
            if item.memory_type == "module_execution" and item.module_name
        },
        "known_finding_count": len(finding_memories),
        "asset_fingerprints": {item.asset_key: item.fingerprint for item in assets},
        "strategy": "delta_discovery_and_due_revalidation",
    }


def _upsert_memory(profile_id: int, scan_id: str, memory_key: str, values: dict):
    memory = db.session.execute(
        select(SiteTestMemory).where(
            SiteTestMemory.profile_id == profile_id,
            SiteTestMemory.memory_key == memory_key,
        )
    ).scalar_one_or_none()
    now = _now()
    if memory is None:
        memory = SiteTestMemory(
            profile_id=profile_id,
            memory_key=memory_key,
            first_seen=now,
            observation_count=1,
        )
        db.session.add(memory)
    else:
        memory.observation_count = int(memory.observation_count or 0) + 1
    for name, value in values.items():
        setattr(memory, name, value)
    memory.last_scan_id = scan_id
    memory.last_seen = now
    return memory


def persist_site_intelligence(
    scan_id: str,
    target_url: str,
    options: dict,
    results: dict,
):
    """Persist graph, first/last-seen state, and non-sensitive test history for one scan."""
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return {"persisted": False, "reason": "scan_record_not_found"}

    results = results if isinstance(results, dict) else {}
    scan_stats = results.get("scan_stats", {})
    scan_stats = scan_stats if isinstance(scan_stats, dict) else {}
    final_status = str(scan_stats.get("status") or scan.status or "").lower()
    if final_status != "completed":
        return {
            "persisted": False,
            "reason": "scan_not_completed",
            "scan_status": final_status or "unknown",
        }

    owner_id = int(scan.user_id)
    identity = site_profile_identity(owner_id, target_url, options or {})
    graph = build_application_graph(target_url, options or {}, results)
    graph_completeness = graph.get("completeness", {})
    if (
        not isinstance(graph_completeness, dict)
        or graph_completeness.get("complete") is not True
    ):
        return {
            "persisted": False,
            "reason": "graph_incomplete",
            "graph_fingerprint": graph.get("fingerprint", ""),
            "graph_summary": graph.get("summary", {}),
            "graph_completeness": graph_completeness,
        }
    profile_query = select(SiteProfile).where(
        SiteProfile.owner_id == owner_id,
        SiteProfile.profile_key == identity["profile_key"],
    ).with_for_update()
    profile = db.session.execute(profile_query).scalar_one_or_none()
    now = _now()
    if profile is None:
        profile = SiteProfile(
            owner_id=owner_id,
            profile_key=identity["profile_key"],
            canonical_origin=identity["canonical_origin"],
            scope_fingerprint=identity["scope_fingerprint"],
            created_at=now,
            updated_at=now,
        )
        db.session.add(profile)
        try:
            db.session.flush()
        except IntegrityError:
            # Two scans for the same owner/scope may start simultaneously. The
            # unique key is authoritative; after losing the insert race, reload
            # the winner's row under a write lock before updating its graph.
            db.session.rollback()
            scan = db.session.get(Scan, scan_id)
            if scan is None:
                raise
            profile = db.session.execute(profile_query).scalar_one_or_none()
            if profile is None:
                raise

    old_assets = db.session.execute(
        select(SiteAsset).where(SiteAsset.profile_id == profile.id)
    ).scalars().all()
    old_by_key = {item.asset_key: item for item in old_assets}
    new_by_key = {item["key"]: item for item in graph["nodes"]}
    delta = {
        "new": [], "changed": [], "unchanged": 0,
        "new_findings": 0, "changed_findings": 0, "unchanged_findings": 0,
    }
    asset_rows = {
        item.asset_key: item for item in old_assets
    }
    for node in graph["nodes"]:
        existing = asset_rows.get(node["key"])
        is_finding_node = node.get("type") == "finding"
        if existing is None:
            if is_finding_node:
                delta["new_findings"] += 1
            else:
                delta["new"].append(node["key"])
            existing = SiteAsset(
                profile_id=profile.id,
                asset_key=node["key"],
                asset_type=node["type"],
                locator=node["locator"][:2048],
                fingerprint=node["fingerprint"],
                state="active",
                attributes_json=_json(node["attributes"]),
                first_seen=now,
                last_seen=now,
            )
            db.session.add(existing)
        else:
            if existing.fingerprint == node["fingerprint"]:
                if is_finding_node:
                    delta["unchanged_findings"] += 1
                else:
                    delta["unchanged"] += 1
            else:
                if is_finding_node:
                    delta["changed_findings"] += 1
                else:
                    delta["changed"].append(node["key"])
            existing.asset_type = node["type"]
            existing.locator = node["locator"][:2048]
            existing.fingerprint = node["fingerprint"]
            existing.state = "active"
            existing.attributes_json = _json(node["attributes"])
            existing.last_seen = now

    old_relations = db.session.execute(
        select(SiteRelation).where(SiteRelation.profile_id == profile.id)
    ).scalars().all()
    relation_by_key = {item.relation_key: item for item in old_relations}
    new_relation_keys = set()
    for edge in graph["edges"]:
        key = edge["key"]
        new_relation_keys.add(key)
        existing = relation_by_key.get(key)
        if existing is None:
            db.session.add(SiteRelation(
                profile_id=profile.id,
                relation_key=key,
                source_asset_key=edge["source_key"],
                target_asset_key=edge["target_key"],
                relation_type=edge["type"],
                attributes_json=_json(edge["attributes"]),
                first_seen=now,
                last_seen=now,
            ))
        else:
            existing.last_seen = now
            existing.attributes_json = _json(edge["attributes"])

    # No asset is deleted just because a bounded crawl did not see it this time.
    # The graph records "not observed" only after a future completeness-aware pass.
    profile.graph_fingerprint = graph["fingerprint"]
    profile.graph_json = _json(graph)
    profile.scan_count = int(profile.scan_count or 0) + 1
    profile.last_scan_id = scan_id
    profile.last_scan_status = str((results.get("scan_stats") or {}).get("status", scan.status))[:20]
    profile.last_scan_at = now
    profile.updated_at = now

    # Record what ran and what it found, but never retain payloads or response bodies.
    coverage = results.get("scan_coverage", {})
    coverage = coverage if isinstance(coverage, dict) else {}
    module_states = coverage.get("module_states", {})
    module_states = module_states if isinstance(module_states, dict) else {}
    for module_name, state in module_states.items():
        module_name = str(module_name)[:96]
        state = str(state)[:32]
        memory_key = _hash(f"module_execution|{module_name}")
        # A cached module was not executed. Preserve its last real result and
        # expiry rather than extending the cache window on every cache hit.
        if state == "cached":
            continue
        try:
            cache_hours = int((options or {}).get("site_scan_cache_hours", 24))
        except (TypeError, ValueError):
            cache_hours = 24
        cache_hours = max(1, min(cache_hours, 168))
        _upsert_memory(profile.id, scan_id, memory_key, {
            "memory_type": "module_execution",
            "module_name": module_name,
            "asset_key": None,
            "result_state": state,
            "target_fingerprint": graph["fingerprint"],
            "evidence_fingerprint": "",
            "next_review_at": now + timedelta(hours=cache_hours),
            "metadata_json": _json({"scope": "site_level", "state": state}),
        })

    finding_nodes_by_identity = {}
    for node in graph["nodes"]:
        if not isinstance(node, dict) or node.get("type") != "finding":
            continue
        attributes = node.get("attributes", {})
        attributes = attributes if isinstance(attributes, dict) else {}
        endpoint_locator = str(attributes.get("endpoint_locator") or "")
        finding_identity = (
            endpoint_locator,
            str(attributes.get("cwe") or "")[:20],
            str(node.get("label") or "").casefold(),
        )
        finding_nodes_by_identity[finding_identity] = node

    for finding in (results.get("vulnerabilities", []) or [])[:500]:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence", {})
        evidence = evidence if isinstance(evidence, dict) else {}
        safe = sanitise_url(
            str(evidence.get("url") or evidence.get("vulnerable_url") or ""),
            target_url,
            identity["scope_hosts"],
            _scope_ports(target_url, options or {}),
        )
        name = str(finding.get("name") or "Finding")[:120]
        cwe = str(finding.get("cwe") or "")[:20]
        locator = safe["locator"] if safe else identity["canonical_origin"] + "/"
        asset = finding_nodes_by_identity.get((locator, cwe, name.casefold()))
        asset_key = asset["key"] if asset else ""
        severity = str(finding.get("severity") or "Info")[:20]
        try:
            confidence = round(float(finding.get("confidence")), 3)
        except (TypeError, ValueError):
            confidence = 0.0
        result_state = "confirmed" if confidence >= 0.85 else "candidate"
        memory_key = _hash(f"finding|{cwe}|{name.casefold()}|{asset_key}")
        evidence_fingerprint = _hash({
            "name": name,
            "cwe": cwe,
            "severity": severity,
            "asset_key": asset_key,
            "evidence_fields": sorted(
                key for key in evidence.keys()
                if key not in {"payload", "payload_sent", "proof_of_concept", "response_snippet"}
            ),
        })
        _upsert_memory(profile.id, scan_id, memory_key, {
            "memory_type": "finding",
            "module_name": "",
            "asset_key": asset_key or None,
            "result_state": result_state,
            "target_fingerprint": asset["fingerprint"] if asset else graph["fingerprint"],
            "evidence_fingerprint": evidence_fingerprint,
            "next_review_at": now + timedelta(days=7 if severity in {"Critical", "High"} else 14),
            "metadata_json": _json({
                "name": name,
                "cwe": cwe,
                "severity": severity,
                "confidence": confidence,
                "locator": locator,
            }),
        })

    db.session.commit()
    delta_summary = {
        "new_assets": len(delta["new"]),
        "changed_assets": len(delta["changed"]),
        "unchanged_assets": int(delta["unchanged"]),
        "new_findings": int(delta["new_findings"]),
        "changed_findings": int(delta["changed_findings"]),
        "unchanged_findings": int(delta["unchanged_findings"]),
        "new_asset_keys": delta["new"][:200],
        "changed_asset_keys": delta["changed"][:200],
        "removed_assets_inferred": 0,
    }
    previous_profile = int(profile.scan_count or 0) > 1
    return {
        "persisted": True,
        "profile_id": profile.id,
        "profile_key": profile.profile_key,
        "canonical_origin": profile.canonical_origin,
        "scan_count": int(profile.scan_count),
        "graph_summary": graph["summary"],
        "graph_fingerprint": graph["fingerprint"],
        "delta": delta_summary,
        "learning": {
            "is_returning_site": previous_profile,
            "module_memories_updated": len(module_states),
            "finding_memories_updated": sum(
                1 for item in (results.get("vulnerabilities", []) or [])
                if isinstance(item, dict)
            ),
            "raw_payloads_persisted": False,
            "request_bodies_persisted": False,
            "credential_values_persisted": False,
        },
        "next_scan_strategy": (
            "Prioritize new or changed assets, revalidate due findings, and schedule periodic full coverage."
            if previous_profile else
            "Establish the baseline graph and test history; use it as the starting point for later delta scans."
        ),
    }


def get_site_profile_for_owner(owner_id: int, profile_id: int):
    """Return a graph only when the requesting account owns the site profile."""
    profile = db.session.execute(
        select(SiteProfile).where(
            SiteProfile.id == int(profile_id),
            SiteProfile.owner_id == int(owner_id),
        )
    ).scalar_one_or_none()
    if profile is None:
        return None
    try:
        graph = json.loads(profile.graph_json or "{}")
    except (TypeError, ValueError):
        graph = {}
    memories = db.session.execute(
        select(SiteTestMemory).where(SiteTestMemory.profile_id == profile.id)
    ).scalars().all()
    graph = graph if isinstance(graph, dict) else {}
    graph.setdefault("nodes", [])
    graph.setdefault("edges", [])
    known_node_keys = {
        str(item.get("key"))
        for item in graph["nodes"]
        if isinstance(item, dict) and item.get("key")
    }
    historical_assets = db.session.execute(
        select(SiteAsset).where(
            SiteAsset.profile_id == profile.id,
            SiteAsset.asset_type == "finding",
        )
    ).scalars().all()
    historical_by_key = {item.asset_key: item for item in historical_assets}
    node_by_locator = {
        str(item.get("locator")): str(item.get("key"))
        for item in graph["nodes"]
        if isinstance(item, dict) and item.get("locator") and item.get("key")
    }
    site_node = next(
        (item for item in graph["nodes"] if isinstance(item, dict) and item.get("type") == "site"),
        None,
    )
    site_key = str(site_node.get("key")) if site_node else ""
    historical_findings_added = 0
    for memory in memories:
        if memory.memory_type != "finding" or not memory.asset_key:
            continue
        asset_key = str(memory.asset_key)
        if asset_key in known_node_keys:
            continue
        asset = historical_by_key.get(asset_key)
        try:
            metadata = json.loads(memory.metadata_json or "{}")
        except (TypeError, ValueError):
            metadata = {}
        if not isinstance(metadata, dict):
            metadata = {}
        locator = str(metadata.get("locator") or (asset.locator if asset else "") or profile.canonical_origin)
        # Historical observations are retained explicitly as not re-tested.
        # They are never presented as resolved solely because a later scan omitted them.
        graph["nodes"].append({
            "id": asset_key[:16],
            "key": asset_key,
            "type": "finding",
            "label": str(metadata.get("name") or "Previously observed finding")[:120],
            "locator": locator[:2048],
            "fingerprint": asset.fingerprint if asset else memory.evidence_fingerprint,
            "attributes": {
                "severity": str(metadata.get("severity") or "Info")[:20],
                "cwe": str(metadata.get("cwe") or "")[:20],
                "confidence": metadata.get("confidence"),
                "historical": True,
                "revalidation_state": "not_retested",
                "last_observed_at": memory.last_seen.isoformat() if memory.last_seen else None,
            },
        })
        endpoint_key = node_by_locator.get(locator, site_key)
        if endpoint_key:
            edge_key = _hash(f"{endpoint_key}|has_historical_finding|{asset_key}")
            graph["edges"].append({
                "id": edge_key[:16],
                "key": edge_key,
                "source": endpoint_key[:16],
                "source_key": endpoint_key,
                "target": asset_key[:16],
                "target_key": asset_key,
                "type": "has_historical_finding",
                "attributes": {"revalidation_state": "not_retested"},
            })
        known_node_keys.add(asset_key)
        historical_findings_added += 1

    counts = {}
    for node in graph["nodes"]:
        if isinstance(node, dict):
            node_type = str(node.get("type") or "unknown")
            counts[node_type] = counts.get(node_type, 0) + 1
    summary = graph.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    summary["node_count"] = len(graph["nodes"])
    summary["edge_count"] = len(graph["edges"])
    summary["counts_by_type"] = counts
    summary["findings"] = counts.get("finding", 0)
    summary["historical_findings_not_retested"] = historical_findings_added
    graph["summary"] = summary

    return {
        "id": profile.id,
        "origin": profile.canonical_origin,
        "scan_count": profile.scan_count,
        "last_scan_at": profile.last_scan_at.isoformat() if profile.last_scan_at else None,
        "graph_fingerprint": profile.graph_fingerprint,
        "graph": graph,
        "memory_summary": {
            "total_records": len(memories),
            "known_findings": sum(1 for item in memories if item.memory_type == "finding"),
            "historical_findings_not_retested": historical_findings_added,
            "due_modules": sorted({
                item.module_name for item in memories
                if item.memory_type == "module_execution"
                and item.module_name
                and _is_due(item.next_review_at)
            }),
        },
    }
