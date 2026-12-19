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


_GRAPH_VERSION = 6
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
    scope_fingerprint = _hash({
        "hosts": sorted(allowed_hosts),
        "ports": sorted(allowed_ports),
    })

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
    page_nodes = {}
    input_field_nodes_by_name = {}
    sources = (
        ("urls_found", "route", "crawler"),
        ("page_inventory", "route", "page_inventory"),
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
        observed_get = source == "crawler"
        attributes = {
            "host": safe["host"],
            "source": source,
            "query_parameter_names": safe["query_parameter_names"],
            **({"method": "GET", "observed_method": "GET", "method_evidence": "crawler_request"}
               if observed_get else {}),
            **_classify_route_risk(safe["path"], "GET" if observed_get else None),
        }
        key = add_node(asset_type, safe["locator"], safe["path"], attributes)
        if key:
            endpoint_nodes[safe["locator"]] = key
            if asset_type == "route":
                page_nodes[safe["locator"]] = key
            attach_endpoint(safe["host"], safe["path"], key, "exposes")

    # JavaScript assets are mapped to the pages that load them, then to the API
    # endpoints and import dependencies extracted by the shared static analyzer.
    javascript_inventory = context.get("javascript_asset_inventory", {})
    javascript_inventory = javascript_inventory if isinstance(javascript_inventory, dict) else {}
    javascript_nodes = {}
    for inventory_key, script_record in list(javascript_inventory.items())[:500]:
        if not isinstance(script_record, dict):
            continue
        safe_script = safe_url(str(script_record.get("script_url") or inventory_key))
        if not safe_script:
            continue
        script_locator = safe_script["locator"]
        script_key = add_node(
            "javascript_asset",
            script_locator,
            safe_script["path"],
            {
                "host": safe_script["host"],
                "script_kind": str(script_record.get("script_kind") or "external")[:16],
                "content_sha256": str(script_record.get("content_sha256") or "")[:64],
                "bytes_analyzed": max(0, min(1024 * 1024, int(script_record.get("bytes_analyzed") or 0))),
                "endpoint_count": len(_items(script_record.get("endpoints", []))[:300]),
                "import_count": len(_items(script_record.get("imports", []))[:160]),
                "source": "shared_javascript_analyzer",
            },
        )
        if not script_key:
            continue
        javascript_nodes[script_locator] = script_key
        add_edge(get_host_node(safe_script["host"]), script_key, "serves_asset")

        for raw_page in _items(script_record.get("pages", []))[:100]:
            safe_page = safe_url(str(raw_page or ""))
            if not safe_page:
                continue
            page_key = page_nodes.get(safe_page["locator"]) or endpoint_nodes.get(safe_page["locator"])
            if not page_key:
                page_key = add_node(
                    "page",
                    safe_page["locator"],
                    safe_page["path"],
                    {"host": safe_page["host"], "source": "javascript_source_page"},
                )
                if page_key:
                    page_nodes[safe_page["locator"]] = page_key
                    attach_endpoint(safe_page["host"], safe_page["path"], page_key, "contains_page")
            if page_key:
                add_edge(page_key, script_key, "loads_script", {
                    "relationship": "static_script_reference",
                    "causality_proven": False,
                })

        for endpoint_record in _items(script_record.get("endpoints", []))[:300]:
            if not isinstance(endpoint_record, dict):
                continue
            safe_endpoint = safe_url(str(endpoint_record.get("url") or ""))
            if not safe_endpoint:
                continue
            endpoint_key = endpoint_nodes.get(safe_endpoint["locator"])
            method = str(endpoint_record.get("method") or "GET").upper()[:12]
            protocol = str(endpoint_record.get("protocol") or "http_api")[:24]
            safe_parameters = []
            for parameter in _items(endpoint_record.get("parameters", []))[:80]:
                if not isinstance(parameter, dict):
                    continue
                name = str(parameter.get("name") or "")[:80]
                if not name or _SENSITIVE_NAME.search(name):
                    continue
                location = str(parameter.get("location") or "query")[:20]
                if location not in {"path", "query", "body", "header", "cookie"}:
                    continue
                safe_parameters.append({"name": name, "location": location})
            if not endpoint_key:
                endpoint_key = add_node(
                    "api_endpoint",
                    safe_endpoint["locator"],
                    safe_endpoint["path"],
                    {
                        "host": safe_endpoint["host"],
                        "source": "javascript",
                        "method": method,
                        "protocol": protocol,
                        "parameter_count": len(safe_parameters),
                        **_classify_route_risk(safe_endpoint["path"], method),
                    },
                )
                if endpoint_key:
                    endpoint_nodes[safe_endpoint["locator"]] = endpoint_key
                    attach_endpoint(safe_endpoint["host"], safe_endpoint["path"], endpoint_key, "exposes")
            if endpoint_key:
                add_edge(script_key, endpoint_key, "declares_endpoint", {
                    "method": method,
                    "protocol": protocol,
                    "evidence": str(endpoint_record.get("evidence") or "javascript")[:48],
                    "parameter_names": sorted({item["name"] for item in safe_parameters})[:80],
                })
                for parameter in safe_parameters:
                    name = parameter["name"]
                    field_locator = (
                        f"{safe_endpoint['locator']}|js-field:{parameter['location']}:{name.casefold()}"
                    )
                    field_key = add_node(
                        "input_field",
                        field_locator,
                        name,
                        {
                            "field_type": "string",
                            "location": parameter["location"],
                            "source": "javascript_static_analysis",
                        },
                    )
                    if field_key:
                        input_field_nodes_by_name.setdefault(name.casefold(), set()).add(field_key)
                        add_edge(endpoint_key, field_key, "accepts_parameter", {
                            "location": parameter["location"],
                            "evidence": "javascript_static_analysis",
                        })

        for raw_import in _items(script_record.get("imports", []))[:160]:
            safe_import = safe_url(str(raw_import or ""))
            if not safe_import:
                continue
            imported_key = javascript_nodes.get(safe_import["locator"])
            if not imported_key:
                imported_key = add_node(
                    "javascript_asset",
                    safe_import["locator"],
                    safe_import["path"],
                    {"host": safe_import["host"], "script_kind": "external_import"},
                )
                if imported_key:
                    add_edge(get_host_node(safe_import["host"]), imported_key, "serves_asset")
            if imported_key:
                add_edge(script_key, imported_key, "imports_script", {
                    "network_fetch_attempted": False,
                })

        raw_map = script_record.get("source_map_url")
        safe_map = safe_url(str(raw_map or "")) if raw_map else None
        if safe_map:
            map_key = add_node(
                "static_asset", safe_map["locator"], safe_map["path"],
                {"host": safe_map["host"], "asset_kind": "source_map", "source": "javascript_source_map_reference"},
            )
            if map_key:
                add_edge(script_key, map_key, "references_source_map")

    # Sitemap index documents remain distinct from pages. Their explicit
    # hierarchy is preserved, and URL-set entries are represented as page routes.
    sitemap_nodes = {}
    for document in _items(context.get("sitemap_document_inventory", []))[:24]:
        if not isinstance(document, dict):
            continue
        safe_document = safe_url(str(document.get("url") or ""))
        if not safe_document:
            continue
        sitemap_key = add_node(
            "sitemap_document",
            safe_document["locator"],
            safe_document["path"],
            {
                "host": safe_document["host"],
                "kind": str(document.get("kind") or "urlset")[:16],
                "url_count": max(0, min(2000, int(document.get("url_count") or 0))),
                "child_count": max(0, min(100, int(document.get("child_count") or 0))),
            },
        )
        if sitemap_key:
            sitemap_nodes[safe_document["locator"]] = sitemap_key
            add_edge(get_host_node(safe_document["host"]), sitemap_key, "publishes_sitemap")
    for relation in _items(context.get("sitemap_index_relations", []))[:24]:
        if not isinstance(relation, dict):
            continue
        safe_index = safe_url(str(relation.get("index_url") or ""))
        index_key = sitemap_nodes.get(safe_index["locator"]) if safe_index else None
        if not index_key:
            continue
        for raw_child in _items(relation.get("child_sitemaps", []))[:100]:
            safe_child = safe_url(str(raw_child or ""))
            if not safe_child:
                continue
            child_key = sitemap_nodes.get(safe_child["locator"])
            if not child_key:
                child_key = add_node(
                    "sitemap_document",
                    safe_child["locator"],
                    safe_child["path"],
                    {"host": safe_child["host"], "kind": "declared_child"},
                )
                if child_key:
                    sitemap_nodes[safe_child["locator"]] = child_key
            if child_key:
                add_edge(index_key, child_key, "indexes_sitemap")

    # Typed API routes retain operation identifiers and parameter names only.
    api_contract_nodes = {}
    for route_record in _items(context.get("api_route_inventory", []))[:2000]:
        if not isinstance(route_record, dict):
            continue
        safe_endpoint = safe_url(str(route_record.get("url") or ""))
        if not safe_endpoint:
            continue
        method = str(route_record.get("method") or "GET").upper()[:12]
        operation_id = str(route_record.get("operation_id") or "")[:120]
        endpoint_key = endpoint_nodes.get(safe_endpoint["locator"])
        if not endpoint_key:
            endpoint_key = add_node(
                "api_endpoint",
                safe_endpoint["locator"],
                safe_endpoint["path"],
                {
                    "host": safe_endpoint["host"],
                    "source": "openapi",
                    "method": method,
                    **_classify_route_risk(safe_endpoint["path"], method),
                },
            )
            if endpoint_key:
                endpoint_nodes[safe_endpoint["locator"]] = endpoint_key
                attach_endpoint(safe_endpoint["host"], safe_endpoint["path"], endpoint_key, "exposes")
        operation_key = add_node(
            "api_operation",
            f"{safe_endpoint['locator']}|{method}|{operation_id or 'operation'}",
            f"{method} {operation_id or safe_endpoint['path']}",
            {
                "method": method,
                "operation_id": operation_id,
                "operation_type": str(route_record.get("operation_type") or "")[:24],
                "tags": [
                    str(tag)[:80] for tag in _items(route_record.get("tags", []))[:20]
                    if tag and not _SENSITIVE_NAME.search(str(tag))
                ],
                "read_only": bool(route_record.get("read_only")),
                "operator_review_required": method not in {"GET", "HEAD", "OPTIONS"},
                "source": "openapi",
            },
        )
        if endpoint_key and operation_key:
            add_edge(endpoint_key, operation_key, "supports_operation", {"method": method})
        document_url = safe_url(str(route_record.get("document_url") or ""))
        if document_url:
            contract_key = api_contract_nodes.get(document_url["locator"])
            if not contract_key:
                contract_key = add_node(
                    "api_contract",
                    document_url["locator"],
                    document_url["path"],
                    {"contract_kind": "openapi", "source": "api_discovery"},
                )
                if contract_key:
                    api_contract_nodes[document_url["locator"]] = contract_key
                    add_edge(get_host_node(document_url["host"]), contract_key, "documents_api")
            if contract_key and endpoint_key:
                add_edge(contract_key, endpoint_key, "documents_endpoint")
        for parameter in _items(route_record.get("parameters", []))[:100]:
            if not isinstance(parameter, dict):
                continue
            name = str(parameter.get("name") or "")[:100]
            if not name or _SENSITIVE_NAME.search(name):
                continue
            location = str(parameter.get("in") or parameter.get("location") or "query")[:20]
            if location not in {"path", "query", "header", "cookie", "body"}:
                continue
            field_key = add_node(
                "input_field",
                f"{safe_endpoint['locator']}|openapi:{method}:{location}:{name.casefold()}",
                name,
                {
                    "field_type": str(parameter.get("type") or "unknown")[:40],
                    "location": location,
                    "source": "openapi",
                    "required": bool(parameter.get("required")),
                },
            )
            if field_key:
                input_field_nodes_by_name.setdefault(name.casefold(), set()).add(field_key)
                add_edge(operation_key, field_key, "accepts_parameter", {"location": location})

    # Static resources are first-class assets, not application routes or test
    # endpoints. Link each scoped resource to the host that serves it.
    for raw_asset in _items(context.get("asset_references", []))[:2000]:
        asset_url = raw_asset.get("url", "") if isinstance(raw_asset, dict) else raw_asset
        safe_asset = safe_url(str(asset_url or ""))
        if not safe_asset:
            continue
        asset_parts = urlsplit(safe_asset["locator"]).path.rsplit(".", 1)
        extension = ("." + asset_parts[-1].casefold()) if len(asset_parts) == 2 else ""
        asset_key = add_node(
            "static_asset", safe_asset["locator"], safe_asset["path"],
            {
                "host": safe_asset["host"],
                "asset_kind": extension or "static_resource",
                "source": "crawler_asset_inventory",
            },
        )
        if asset_key:
            add_edge(get_host_node(safe_asset["host"]), asset_key, "serves_asset")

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
            r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+",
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
        page_url = safe_url(str(form.get("page_url") or ""))
        if page_url:
            page_key = page_nodes.get(page_url["locator"])
            if not page_key:
                page_key = add_node(
                    "page", page_url["locator"], page_url["path"],
                    {"host": page_url["host"], "source": "form_source_page"},
                )
                if page_key:
                    page_nodes[page_url["locator"]] = page_key
            if page_key and form_key:
                add_edge(page_key, form_key, "contains_form", {
                    "method": method, "source": str(form.get("source") or "discovery")[:40],
                })
        document_url = safe_url(str(form.get("document_url") or ""))
        if document_url:
            contract_key = api_contract_nodes.get(document_url["locator"])
            if not contract_key:
                contract_key = add_node(
                    "api_contract", document_url["locator"], document_url["path"],
                    {"contract_kind": "api_contract", "source": str(form.get("source") or "api_discovery")[:40]},
                )
                if contract_key:
                    api_contract_nodes[document_url["locator"]] = contract_key
                    add_edge(get_host_node(document_url["host"]), contract_key, "documents_api")
            if contract_key and endpoint_key:
                add_edge(contract_key, endpoint_key, "documents_endpoint")
        for field in fields:
            field_name = str(field.get("name") or "")[:100]
            if not field_name or _SENSITIVE_NAME.search(field_name):
                continue
            field_location = str(field.get("location") or "body")[:20]
            json_path = field.get("json_path", [])
            field_locator = (
                f"{form_locator}|field:{field_location}:"
                f"{field_name.casefold()}:{_hash(json_path)}"
            )
            field_key = add_node(
                "input_field",
                field_locator,
                field_name,
                {
                    "field_type": str(field.get("type") or "unknown")[:40],
                    "location": field_location,
                    "json_path": json_path if isinstance(json_path, list) else [],
                    "source": "form_inventory",
                },
            )
            if field_key:
                input_field_nodes_by_name.setdefault(field_name.casefold(), set()).add(field_key)
                add_edge(form_key, field_key, "contains_input", {
                    "location": field_location,
                    "field_type": str(field.get("type") or "unknown")[:40],
                })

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

    # GraphQL root fields are operations, not merely untyped schema fields.
    # The introspection adapter records names only; return types and argument values
    # are intentionally not guessed or persisted.
    for schema_record in _items(context.get("graphql_schema_inventory", []))[:8]:
        if not isinstance(schema_record, dict):
            continue
        safe = safe_url(str(schema_record.get("url", "")))
        if not safe:
            continue
        endpoint_key = endpoint_nodes.get(safe["locator"])
        if not endpoint_key:
            continue
        root_types = schema_record.get("root_types", {})
        if not isinstance(root_types, dict):
            continue
        type_records = [
            item for item in _items(schema_record.get("types", []))
            if isinstance(item, dict)
        ]
        for root_kind, root_type_name in root_types.items():
            root_kind = str(root_kind or "")[:32]
            root_type_name = str(root_type_name or "")[:120]
            if root_kind not in {"queryType", "mutationType", "subscriptionType"} or not root_type_name:
                continue
            root_record = next(
                (item for item in type_records if str(item.get("name") or "") == root_type_name),
                None,
            )
            if not root_record:
                continue
            type_key = add_node(
                "api_type",
                f"{safe['locator']}|type:{root_type_name}",
                root_type_name,
                {"kind": str(root_record.get("kind") or "OBJECT")[:32], "protocol": "graphql"},
            )
            operation_kind = root_kind[:-4].casefold()
            requires_review = operation_kind in {"mutation", "subscription"}
            for field_name in _items(root_record.get("fields", []))[:80]:
                field_name = str(field_name or "")[:100]
                if not field_name or field_name.startswith("__") or _SENSITIVE_NAME.search(field_name):
                    continue
                operation_key = add_node(
                    "api_operation",
                    f"{safe['locator']}|graphql|{operation_kind}|{field_name.casefold()}",
                    field_name,
                    {
                        "protocol": "graphql",
                        "operation_kind": operation_kind,
                        "root_type": root_type_name,
                        "operator_review_required": requires_review,
                        "active_test_policy": (
                            "manual_approval_and_non_destructive_profile"
                            if requires_review else "read_only_query_only"
                        ),
                        "return_type_inferred": False,
                    },
                )
                add_edge(endpoint_key, operation_key, "exposes_operation", {
                    "protocol": "graphql",
                    "operation_kind": operation_kind,
                    "operator_review_required": requires_review,
                })
                add_edge(type_key, operation_key, "declares_operation", {
                    "operation_kind": operation_kind,
                })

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
    invariant_field_hints = {
        "price_and_amount_integrity": {
            "price", "amount", "total", "subtotal", "fee", "balance",
            "credit", "debit", "cost", "rate",
        },
        "quantity_and_inventory": {
            "quantity", "qty", "stock", "inventory", "unit", "units",
            "available", "count",
        },
        "object_ownership_and_authorization": {
            "user", "owner", "account", "cart", "order", "invoice",
            "profile", "tenant", "resource", "customer", "member",
            "project", "document",
        },
        "coupon_and_discount_rules": {
            "coupon", "promo", "discount", "voucher", "reward",
        },
        "workflow_state_transitions": {
            "status", "state", "stage", "transaction", "payment",
            "confirm", "approve", "cancel",
        },
    }

    def semantic_tokens(value):
        return set(re.findall(r"[a-z0-9]+", str(value or "").casefold()))

    def associate_field_with_invariant(field_name, invariant_name):
        tokens = semantic_tokens(field_name)
        hints = invariant_field_hints.get(str(invariant_name or "").casefold(), set())
        return bool(tokens.intersection(hints))

    workflow_inventory = workflow_inventory if isinstance(workflow_inventory, (list, tuple, set)) else []
    for workflow_index, workflow in enumerate(_items(workflow_inventory)[:100]):
        if not isinstance(workflow, dict):
            continue
        raw_label = str(workflow.get("workflow_name") or workflow.get("workflow_file") or "workflow")[:120]
        label = raw_label if not _SENSITIVE_NAME.search(raw_label) else "Sensitive workflow (redacted)"
        workflow_identity = _hash({
            "workflow": label.casefold(),
            "source": str(workflow.get("workflow_file") or "")[:160],
            "index": workflow_index,
        })
        steps = _items(workflow.get("endpoint_steps", []))[:40]
        invariants = [
            str(item)[:100] for item in _items(workflow.get("business_invariants_detected", []))[:30]
            if item and not _SENSITIVE_NAME.search(str(item))
        ]
        key = add_node("workflow", f"workflow:{workflow_identity}", label, {
            "endpoint_count": len(steps),
            "invariant_count": len(invariants),
            "contains_stateful_steps": bool(workflow.get("contains_state_changing_steps")),
            "contains_auth_flow": bool(workflow.get("contains_auth_flow")),
            "read_only_only": bool(workflow.get("read_only_only")),
            "source": "workflow_definition",
        })
        add_edge(site_key, key, "contains_workflow")

        step_nodes_by_id = {}
        step_nodes_by_path = {}
        ordered_step_keys = []
        for step_index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            method = str(step.get("method") or "GET").upper()[:12]
            if not re.fullmatch(r"[A-Z]{1,12}", method):
                method = "GET"
            raw_endpoint = str(step.get("url") or step.get("path") or "")
            safe = safe_url(raw_endpoint)
            if not safe:
                continue
            endpoint_key = endpoint_nodes.get(safe["locator"])
            if not endpoint_key:
                endpoint_key = add_node(
                    "api_endpoint", safe["locator"], safe["path"],
                    {
                        "host": safe["host"],
                        "method": method,
                        "source": "workflow_definition",
                        **_classify_route_risk(safe["path"], method),
                    },
                )
                if endpoint_key:
                    endpoint_nodes[safe["locator"]] = endpoint_key
                    attach_endpoint(safe["host"], safe["path"], endpoint_key, "exposes")
            if not endpoint_key:
                continue

            step_locator = f"{workflow_identity}|step:{step_index}|{method}|{safe['locator']}"
            step_key = add_node(
                "workflow_step",
                step_locator,
                f"{step_index + 1}. {method} {safe['path']}",
                {
                    "sequence_index": step_index,
                    "method": method,
                    "endpoint_locator": safe["locator"],
                    "state_changing": method not in {"GET", "HEAD", "OPTIONS"},
                    "execution_attempted": False,
                },
            )
            if not step_key:
                continue
            add_edge(key, step_key, "contains_step", {
                "declared_position": step_index + 1,
                "execution_attempted": False,
            })
            add_edge(step_key, endpoint_key, "targets_endpoint", {"method": method})
            if ordered_step_keys:
                add_edge(ordered_step_keys[-1], step_key, "declared_before", {
                    "sequence_semantics": "workflow_definition_order",
                    "causality_proven": False,
                })
            ordered_step_keys.append(step_key)
            step_id = str(step.get("step_id") or "")[:160]
            if step_id:
                step_nodes_by_id[step_id] = step_key
            step_nodes_by_path[(method, safe["locator"])] = step_key

        invariant_keys = {}
        for invariant in invariants:
            invariant_name = invariant[:100]
            invariant_identity = re.sub(r"[^a-z0-9_-]+", "_", invariant_name.casefold()).strip("_")[:100]
            invariant_key = add_node(
                "business_invariant",
                f"{workflow_identity}|invariant:{invariant_identity or _hash(invariant_name)}",
                invariant_name.replace("_", " "),
                {
                    "invariant_code": invariant_name,
                    "association_basis": "workflow_metadata",
                    "security_finding": False,
                },
            )
            invariant_keys[invariant_name.casefold()] = invariant_key
            add_edge(key, invariant_key, "encodes_invariant", {
                "assessment_only": True,
                "security_finding": False,
            })
            for field_name, field_keys in input_field_nodes_by_name.items():
                if associate_field_with_invariant(field_name, invariant_name):
                    for field_key in field_keys:
                        add_edge(field_key, invariant_key, "associated_with_invariant", {
                            "association_basis": "field_name_semantics",
                            "automated_confidence": "heuristic",
                            "security_finding": False,
                        })

        test_cases = _items(workflow.get("test_cases", []))[:40]
        for case_index, case in enumerate(test_cases):
            if not isinstance(case, dict):
                continue
            raw_case_name = str(case.get("name") or f"Test case {case_index + 1}")[:120]
            case_name = raw_case_name if not _SENSITIVE_NAME.search(raw_case_name) else f"Test case {case_index + 1} (redacted)"
            case_key = add_node(
                "workflow_test_case",
                f"{workflow_identity}|case:{case_index}|{_hash(case_name)}",
                case_name,
                {
                    "assertion_type": str(case.get("assertion_type") or "unspecified")[:48],
                    "has_prerequisites": bool(case.get("has_prerequisites")),
                    "execution_skipped": bool(case.get("execution_skipped", True)),
                    "state_change_attempted": False,
                },
            )
            add_edge(key, case_key, "defines_test_case", {"execution_skipped": True})

            target_step_id = str(case.get("target_step") or "")[:160]
            target_step_key = step_nodes_by_id.get(target_step_id)
            if not target_step_key:
                target_method = str(case.get("target_method") or "GET").upper()[:12]
                target_safe = safe_url(str(case.get("target_path") or ""))
                if target_safe:
                    target_step_key = step_nodes_by_path.get((target_method, target_safe["locator"]))
            if target_step_key:
                add_edge(case_key, target_step_key, "targets_workflow_step", {
                    "execution_skipped": True,
                })

            for raw_field_name in _items(case.get("mutated_fields", []))[:80]:
                field_name = str(raw_field_name or "")[:100]
                if not field_name or _SENSITIVE_NAME.search(field_name):
                    continue
                field_keys = input_field_nodes_by_name.get(field_name.casefold(), set())
                if not field_keys:
                    field_key = add_node(
                        "input_field",
                        f"{workflow_identity}|workflow-field:{field_name.casefold()}",
                        field_name,
                        {
                            "field_type": "unknown",
                            "location": "workflow_definition",
                            "source": "workflow_test_case",
                        },
                    )
                    field_keys = {field_key} if field_key else set()
                    if field_key:
                        input_field_nodes_by_name.setdefault(field_name.casefold(), set()).add(field_key)
                for field_key in field_keys:
                    add_edge(case_key, field_key, "targets_input", {
                        "execution_skipped": True,
                        "field_name_only": True,
                    })

        # Also connect workflow-declared fields to relevant invariants after the
        # test-case layer has introduced any fields absent from discovered forms.
        for invariant_name, invariant_key in invariant_keys.items():
            for field_name, field_keys in input_field_nodes_by_name.items():
                if associate_field_with_invariant(field_name, invariant_name):
                    for field_key in field_keys:
                        add_edge(field_key, invariant_key, "associated_with_invariant", {
                            "association_basis": "field_name_semantics",
                            "automated_confidence": "heuristic",
                            "security_finding": False,
                        })

    # Merge passive browser flow, page, and loader correlations into the durable graph.
    # Session IDs and loader IDs are deliberately discarded; observed ordering never
    # becomes a claim of causality, and this phase itself sends no requests.
    browser_graph = context.get("browser_workflow_graph", {})
    browser_graph = browser_graph if isinstance(browser_graph, dict) else {}

    def ensure_browser_page(raw_page):
        safe = safe_url(str(raw_page or ""))
        if not safe:
            return None, None
        page_key = add_node(
            "page",
            safe["locator"],
            safe["path"],
            {"host": safe["host"], "source": "browser_navigation"},
        )
        return page_key, safe

    def ensure_browser_endpoint(raw_endpoint, fallback_method="GET"):
        text_value = str(raw_endpoint or "").strip()
        match = re.match(r"^([A-Z]{1,12})\s+(.+)$", text_value)
        if match:
            method = match.group(1).upper()
            raw_url = match.group(2)
        else:
            method = str(fallback_method or "GET").upper()[:12]
            raw_url = text_value
        if not re.fullmatch(r"[A-Z]{1,12}", method):
            method = "GET"
        safe = safe_url(raw_url)
        if not safe:
            return None, None, method
        endpoint_key = endpoint_nodes.get(safe["locator"])
        if not endpoint_key:
            endpoint_key = add_node(
                "api_endpoint",
                safe["locator"],
                safe["path"],
                {
                    "host": safe["host"],
                    "method": method,
                    "source": "browser_workflow",
                    **_classify_route_risk(safe["path"], method),
                },
            )
            if endpoint_key:
                endpoint_nodes[safe["locator"]] = endpoint_key
                attach_endpoint(safe["host"], safe["path"], endpoint_key, "communicates_with")
        elif endpoint_key in nodes:
            methods = set(_items(nodes[endpoint_key]["attributes"].get("observed_methods", [])))
            methods.add(method)
            nodes[endpoint_key]["attributes"]["observed_methods"] = sorted(methods)
            nodes[endpoint_key]["fingerprint"] = _hash({
                "type": nodes[endpoint_key]["type"],
                "locator": nodes[endpoint_key]["locator"],
                "attributes": nodes[endpoint_key]["attributes"],
            })
        return endpoint_key, safe, method

    flows = _items(browser_graph.get("flows", []))[:200]
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        source_page_key, source_page_safe = ensure_browser_page(flow.get("source_page"))
        prepared_steps = []
        for step in _items(flow.get("steps", []))[:100]:
            if not isinstance(step, dict):
                continue
            endpoint_key, safe, method = ensure_browser_endpoint(
                f"{str(step.get('method') or 'GET').upper()} {step.get('endpoint') or ''}"
            )
            if endpoint_key and safe:
                prepared_steps.append((step, endpoint_key, safe, method))
        if not prepared_steps:
            continue
        flow_fingerprint = _hash({
            "page": source_page_safe["locator"] if source_page_safe else "",
            "steps": [(method, safe["locator"]) for _step, _endpoint, safe, method in prepared_steps],
        })
        flow_key = add_node(
            "browser_flow",
            f"browser-flow:{flow_fingerprint}",
            f"Observed flow from {source_page_safe['path']}" if source_page_safe else "Observed browser flow",
            {
                "source_page": source_page_safe["locator"] if source_page_safe else "",
                "step_count": len(prepared_steps),
                "sequence_semantics": "observed_order_only",
                "causality_proven": False,
                "source": "passive_browser_telemetry",
            },
        )
        if source_page_key:
            add_edge(source_page_key, flow_key, "initiates_observed_flow", {
                "causality_proven": False,
            })
        previous_step_key = None
        for step_index, (step, endpoint_key, safe, method) in enumerate(prepared_steps):
            try:
                response_status = int(step.get("status") or 0)
            except (TypeError, ValueError):
                response_status = 0
            step_key = add_node(
                "browser_flow_step",
                f"{flow_fingerprint}|step:{step_index}|{method}|{safe['locator']}",
                f"{step_index + 1}. {method} {safe['path']}",
                {
                    "sequence_index": step_index,
                    "method": method,
                    "endpoint_locator": safe["locator"],
                    "response_status": response_status,
                    "status_class": str(step.get("status_class") or "unknown")[:12],
                    "resource_type": str(step.get("resource_type") or "")[:24],
                    "protocol": str(step.get("protocol") or "http_api")[:32],
                    "initiator_type": str(step.get("initiator_type") or "")[:32],
                    "failed": bool(step.get("failed")),
                    "state_changing": bool(step.get("state_changing")),
                    "sequence_semantics": "observed_order_only",
                    "causality_proven": False,
                },
            )
            add_edge(flow_key, step_key, "contains_observed_step", {
                "sequence_index": step_index,
                "causality_proven": False,
            })
            add_edge(step_key, endpoint_key, "calls_endpoint", {
                "method": method,
                "relationship": "observed_request",
                "causality_proven": False,
            })
            if previous_step_key:
                add_edge(previous_step_key, step_key, "observed_before", {
                    "sequence_semantics": "observed_order_only",
                    "causality_proven": False,
                })
            previous_step_key = step_key

    # Endpoint-to-page edges use source-page metadata collected by the browser analyzer.
    for endpoint in _items(browser_graph.get("endpoints", []))[:500]:
        if not isinstance(endpoint, dict):
            continue
        endpoint_key, safe, method = ensure_browser_endpoint(
            str(endpoint.get("key") or ""),
            next(iter(_items(endpoint.get("methods", []))), "GET"),
        )
        if not endpoint_key or not safe:
            continue
        try:
            observation_count = min(10000, max(0, int(endpoint.get("observations") or 0)))
        except (TypeError, ValueError):
            observation_count = 0
        for source_page in _items(endpoint.get("source_pages", []))[:80]:
            page_key, page_safe = ensure_browser_page(source_page)
            if page_key:
                add_edge(page_key, endpoint_key, "loads_endpoint", {
                    "method": method,
                    "observations": observation_count,
                    "correlation": "browser_source_page_observation",
                    "causality_proven": False,
                })

    # CDP loader correlation links page navigations to API requests without
    # retaining frame IDs, browser session IDs, loader IDs, or request bodies.
    for session in _items(browser_graph.get("browser_sessions", []))[:200]:
        if not isinstance(session, dict):
            continue
        for page_step in _items(session.get("page_steps", []))[:100]:
            if not isinstance(page_step, dict):
                continue
            page_key, page_safe = ensure_browser_page(
                page_step.get("to_page") or page_step.get("from_page")
            )
            if not page_key:
                continue
            for endpoint_text in _items(page_step.get("unique_api_endpoints", []))[:80]:
                endpoint_key, safe, method = ensure_browser_endpoint(endpoint_text)
                if endpoint_key:
                    add_edge(page_key, endpoint_key, "loader_observed_request", {
                        "relationship": "observed_navigation_and_loader_correlation",
                        "causality_proven": False,
                    })

    for transition in _items(browser_graph.get("dom_transitions", []))[:250]:
        if not isinstance(transition, dict):
            continue
        page_key, page_safe = ensure_browser_page(transition.get("page"))
        if not page_key or not page_safe:
            continue
        features = [
            str(item)[:80] for item in _items(transition.get("changed_features", []))[:40]
            if item and not _SENSITIVE_NAME.search(str(item))
        ]
        try:
            transition_count = max(0, min(10000, int(transition.get("transition_count") or 0)))
        except (TypeError, ValueError):
            transition_count = 0
        transition_key = add_node(
            "dom_transition",
            f"{page_safe['locator']}|dom:{_hash(sorted(features))}",
            f"DOM transition on {page_safe['path']}",
            {"transition_count": transition_count, "changed_features": features},
        )
        add_edge(page_key, transition_key, "observed_dom_transition", {
            "causality_proven": False,
        })

    for browser_form in _items(browser_graph.get("browser_forms", []))[:500]:
        if not isinstance(browser_form, dict):
            continue
        endpoint_key, safe, method = ensure_browser_endpoint(
            str(browser_form.get("endpoint") or ""),
            browser_form.get("method") or "GET",
        )
        if not endpoint_key or not safe:
            continue
        page_key, page_safe = ensure_browser_page(browser_form.get("source_page"))
        form_fields = []
        for raw_name in _items(browser_form.get("input_names", []))[:80]:
            name = str(raw_name or "")[:100]
            if not name or _SENSITIVE_NAME.search(name):
                continue
            form_fields.append(name)
        form_key = add_node(
            "browser_form",
            f"{safe['locator']}|{method}|browser-form:{_hash(sorted(set(form_fields)))}",
            f"{method} {safe['path']} (browser form)",
            {
                "method": method,
                "field_count": len(set(form_fields)),
                "values_redacted": True,
                "source": "passive_browser_telemetry",
            },
        )
        add_edge(endpoint_key, form_key, "receives_browser_form", {"method": method})
        if page_key:
            add_edge(page_key, form_key, "contains_browser_form", {
                "causality_proven": False,
            })
        for field_name in sorted(set(form_fields)):
            field_locator = f"{safe['locator']}|browser-form:{method}|field:{field_name.casefold()}"
            field_key = add_node(
                "input_field",
                field_locator,
                field_name,
                {
                    "field_type": "unknown",
                    "location": "browser_observed",
                    "source": "browser_form",
                },
            )
            if field_key:
                input_field_nodes_by_name.setdefault(field_name.casefold(), set()).add(field_key)
                add_edge(form_key, field_key, "contains_input", {
                    "location": "browser_observed",
                })

    for navigation in _items(browser_graph.get("page_navigation_edges", []))[:500]:
        if not isinstance(navigation, dict):
            continue
        source_key, source_safe = ensure_browser_page(navigation.get("from_page"))
        target_key, target_safe = ensure_browser_page(navigation.get("to_page"))
        if source_key and target_key:
            try:
                observations_count = max(0, min(10000, int(navigation.get("observations") or 0)))
            except (TypeError, ValueError):
                observations_count = 0
            add_edge(source_key, target_key, "observed_navigation", {
                "observations": observations_count,
                "event_types": [
                    str(item)[:40] for item in _items(navigation.get("event_types", []))[:20]
                ],
                "relationship": "observed_navigation_only",
                "causality_proven": False,
            })

    for variation in _items(browser_graph.get("response_variations", []))[:250]:
        if not isinstance(variation, dict):
            continue
        endpoint_key, safe, method = ensure_browser_endpoint(
            str(variation.get("endpoint") or "")
        )
        if not endpoint_key:
            continue
        try:
            variation_observations = min(10000, max(0, int(variation.get("observations") or 0)))
        except (TypeError, ValueError):
            variation_observations = 0
        variation_key = add_node(
            "response_variation",
            f"{safe['locator'] if safe else 'unknown'}|statuses:{_hash(sorted(_items(variation.get('statuses', []))))}",
            f"Response variation for {safe['path'] if safe else 'endpoint'}",
            {
                "statuses": sorted({
                    int(item) for item in _items(variation.get("statuses", []))
                    if str(item).isdigit()
                })[:20],
                "observations": variation_observations,
                "interpretation": str(variation.get("interpretation") or "state_or_input_dependent_response")[:80],
                "confirmed_vulnerability": False,
            },
        )
        add_edge(endpoint_key, variation_key, "has_response_variation", {
            "confirmed_vulnerability": False,
        })

    # Findings use their stable cross-engine ID; source/proof strings stay out of graph labels.
    finding_node_keys = {}
    for finding in _items(results.get("vulnerabilities", []))[:500]:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence", {})
        evidence = evidence if isinstance(evidence, dict) else {}
        asset_linkage = finding.get("asset_linkage", {})
        asset_linkage = asset_linkage if isinstance(asset_linkage, dict) else {}
        raw_locator = (
            asset_linkage.get("locator")
            or finding.get("request_locator")
            or evidence.get("url")
            or evidence.get("vulnerable_url")
            or evidence.get("endpoint_url")
            or evidence.get("request_url")
            or ""
        )
        safe = safe_url(str(raw_locator or ""))
        locator = safe["locator"] if safe else origin
        severity = str(finding.get("severity", "Info"))[:20]
        cwe = str(finding.get("cwe") or "")[:20]
        name = str(finding.get("name") or "Finding")[:120]
        finding_id = str(finding.get("finding_id") or "")[:40]
        identity_key = str(finding.get("identity_key") or "")[:64]
        confidence = None
        try:
            confidence = round(float(finding.get("confidence")), 3)
        except (TypeError, ValueError):
            pass
        stable_identity = finding_id or f"{locator}|{cwe}|{name}"
        key = add_node("finding", stable_identity, name, {
            "finding_id": finding_id or None,
            "identity_key": identity_key or None,
            "severity": severity,
            "cwe": cwe,
            "confidence": confidence,
            "detection_origin": str(finding.get("detection_origin") or "detection_engine")[:48],
            "origin_stage": str(finding.get("origin_stage") or "detection")[:32],
            "observation_origins": [
                item for item in (finding.get("observation_origins", []) or [])
                if isinstance(item, dict)
            ][:20],
            "endpoint_locator": locator,
            "source_locator": str(finding.get("source_locator") or "")[:2048] or None,
            "request_locator": str(finding.get("request_locator") or "")[:2048] or None,
            "request_reference": str(finding.get("request_reference") or "")[:40] or None,
            "request_method": str(finding.get("request_method") or "")[:12] or None,
            "input_location": str(finding.get("input_location") or "")[:24] or None,
            "source_modules": sorted({
                str(value)[:96] for value in (
                    finding.get("source_modules", [])
                    if isinstance(finding.get("source_modules", []), list) else []
                ) if isinstance(value, str) and value.strip()
            })[:12],
        })
        finding_node_keys[finding_id] = key if finding_id else key

        linked_endpoint_key = str(asset_linkage.get("asset_key") or "")
        if linked_endpoint_key not in nodes:
            linked_endpoint_key = endpoint_nodes.get(locator, site_key)
        add_edge(linked_endpoint_key, key, "has_finding")

        provenance = finding.get("evidence_provenance", {})
        provenance = provenance if isinstance(provenance, dict) else {}
        source_asset_key = str(provenance.get("source_asset_key") or "")
        if source_asset_key and source_asset_key in nodes:
            add_edge(source_asset_key, key, "source_supports_finding")

    node_list = sorted(nodes.values(), key=lambda item: (item["type"], item["label"].casefold()))
    edge_list = sorted(edges.values(), key=lambda item: (item["type"], item["source"], item["target"]))
    # Keep the cache fingerprint structural. Browser request order, response
    # variation and DOM transitions are valuable observations, but they are
    # volatile and must not force a full attack-module rerun on every visit.
    observation_node_types = {
        "browser_flow", "browser_flow_step", "dom_transition", "response_variation",
    }
    observation_edge_types = {
        "initiates_observed_flow", "contains_observed_step", "calls_endpoint",
        "observed_before", "loads_endpoint", "loader_observed_request",
        "observed_navigation", "observed_dom_transition", "has_response_variation",
    }
    surface_nodes = [
        item for item in node_list
        if item["type"] != "finding" and item["type"] not in observation_node_types
    ]
    surface_keys = {item["key"] for item in surface_nodes}
    surface_edges = [
        item for item in edge_list
        if item["source_key"] in surface_keys
        and item["target_key"] in surface_keys
        and item["type"] not in observation_edge_types
    ]
    graph_fingerprint = _hash({
        "version": _GRAPH_VERSION,
        "nodes": [(item["key"], item["fingerprint"]) for item in surface_nodes],
        "edges": [(item["key"], _hash(item["attributes"])) for item in surface_edges],
    })
    surface_edge_keys = {item["key"] for item in surface_edges}
    observation_nodes = [
        item for item in node_list if item["type"] in observation_node_types
    ]
    non_surface_edges = [
        item for item in edge_list if item["key"] not in surface_edge_keys
    ]
    observation_fingerprint = _hash({
        "nodes": [(item["key"], item["fingerprint"]) for item in observation_nodes],
        "edges": [(item["key"], _hash(item["attributes"])) for item in non_surface_edges],
    })
    full_graph_fingerprint = _hash({
        "surface": graph_fingerprint,
        "observations": observation_fingerprint,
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
        "scope_fingerprint": scope_fingerprint,
        "fingerprint": graph_fingerprint,
        "observation_fingerprint": observation_fingerprint,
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
            "static_assets": sum(1 for item in node_list if item["type"] == "static_asset"),
            "javascript_assets": sum(1 for item in node_list if item["type"] == "javascript_asset"),
            "javascript_declared_endpoints": sum(1 for item in edge_list if item["type"] == "declares_endpoint"),
            "page_script_relationships": sum(1 for item in edge_list if item["type"] == "loads_script"),
            "sitemap_documents": sum(1 for item in node_list if item["type"] == "sitemap_document"),
            "sitemap_index_relationships": sum(1 for item in edge_list if item["type"] == "indexes_sitemap"),
            "api_parameter_relationships": sum(1 for item in edge_list if item["type"] == "accepts_parameter"),
            "network_ports": sum(1 for item in node_list if item["type"] == "network_port"),
            "identity_providers": sum(1 for item in node_list if item["type"] == "identity_provider"),
            "api_contracts": sum(1 for item in node_list if item["type"] == "api_contract"),
            "api_types": sum(1 for item in node_list if item["type"] == "api_type"),
            "api_fields": sum(1 for item in node_list if item["type"] == "api_field"),
            "api_operations": sum(1 for item in node_list if item["type"] == "api_operation"),
            "input_fields": sum(1 for item in node_list if item["type"] == "input_field"),
            "workflow_steps": sum(1 for item in node_list if item["type"] == "workflow_step"),
            "business_invariants": sum(1 for item in node_list if item["type"] == "business_invariant"),
            "workflow_test_cases": sum(1 for item in node_list if item["type"] == "workflow_test_case"),
            "browser_flows": sum(1 for item in node_list if item["type"] == "browser_flow"),
            "browser_flow_steps": sum(1 for item in node_list if item["type"] == "browser_flow_step"),
            "browser_pages": sum(1 for item in node_list if item["type"] == "page"),
            "browser_navigation_edges": sum(1 for item in edge_list if item["type"] == "observed_navigation"),
            "browser_observed_order_edges": sum(1 for item in edge_list if item["type"] == "observed_before"),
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
            "adaptive_task_memories": {},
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
    adaptive_task_memories = {}
    for item in memories:
        if item.memory_type != "adaptive_task" or item.module_name != "AdaptiveBehaviorModule":
            continue
        try:
            metadata = json.loads(item.metadata_json or "{}")
        except (TypeError, ValueError):
            metadata = {}
        metadata = metadata if isinstance(metadata, dict) else {}
        task_id = str(metadata.get("task_id") or "")[:32]
        if not task_id:
            continue
        adaptive_task_memories[task_id] = {
            "result_state": str(item.result_state or "")[:32],
            "target_fingerprint": str(item.target_fingerprint or "")[:64],
            "evidence_fingerprint": str(item.evidence_fingerprint or "")[:64],
            "input_fingerprint": str(metadata.get("input_fingerprint") or "")[:64],
            "behavior_fingerprint": str(metadata.get("behavior_fingerprint") or "")[:64],
            "tested_point_fingerprints": [
                str(value)[:64]
                for value in (
                    metadata.get("tested_point_fingerprints", [])
                    if isinstance(metadata.get("tested_point_fingerprints", []), list)
                    else []
                )[:500]
                if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
            ],
            "observation_count": max(0, int(item.observation_count or 0)),
            "last_tested_at": item.last_seen.isoformat() if item.last_seen else None,
            "next_review_at": item.next_review_at.isoformat() if item.next_review_at else None,
            "due": _is_due(item.next_review_at, now),
            "family": str(metadata.get("family") or "")[:64],
            "locator": str(metadata.get("locator") or "")[:2048],
        }
    finding_memory_records = []
    for item in finding_memories:
        try:
            metadata = json.loads(item.metadata_json or "{}")
        except (TypeError, ValueError):
            metadata = {}
        metadata = metadata if isinstance(metadata, dict) else {}
        finding_memory_records.append({
            "asset_key": item.asset_key,
            "result_state": str(item.result_state or ""),
            "target_fingerprint": str(item.target_fingerprint or ""),
            "evidence_fingerprint": str(item.evidence_fingerprint or ""),
            "finding_id": str(metadata.get("finding_id") or "")[:40],
            "identity_key": str(metadata.get("identity_key") or "")[:64],
            "request_reference": str(metadata.get("request_reference") or "")[:40],
            "evidence_refs": [
                value for value in (
                    metadata.get("evidence_refs", [])
                    if isinstance(metadata.get("evidence_refs", []), list)
                    else []
                ) if isinstance(value, dict)
            ][:20],
            "name": str(metadata.get("name") or "")[:120],
            "cwe": str(metadata.get("cwe") or "")[:20],
            "severity": str(metadata.get("severity") or "Info")[:20],
            "confidence": metadata.get("confidence"),
            "locator": str(metadata.get("locator") or "")[:2048],
            "source_modules": [
                str(value)[:96]
                for value in (
                    metadata.get("source_modules", [])
                    if isinstance(metadata.get("source_modules", []), list)
                    else []
                )
                if isinstance(value, str) and value.strip()
            ][:12] or ([str(item.module_name)[:96]] if item.module_name else []),
            "last_seen": item.last_seen.isoformat() if item.last_seen else None,
            "next_review_at": item.next_review_at.isoformat() if item.next_review_at else None,
            "due": _is_due(item.next_review_at, now),
        })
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
        "finding_memories": finding_memory_records[:500],
        "adaptive_task_memories": adaptive_task_memories,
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



def _persist_partial_site_graph(scan, identity, graph, final_status):
    """Persist useful partial topology without replacing trusted maps or learning caches."""
    scan_id = scan.id
    nodes = [
        item for item in graph.get("nodes", [])
        if isinstance(item, dict) and item.get("key")
    ]
    edges = [
        item for item in graph.get("edges", [])
        if isinstance(item, dict) and item.get("key")
    ]
    profile_query = select(SiteProfile).where(
        SiteProfile.owner_id == int(scan.user_id),
        SiteProfile.profile_key == identity["profile_key"],
    ).with_for_update()
    profile = db.session.execute(profile_query).scalar_one_or_none()

    if profile is not None:
        try:
            previous_graph = json.loads(profile.graph_json or "{}")
        except (TypeError, ValueError):
            previous_graph = {}
        if not isinstance(previous_graph, dict):
            previous_graph = {}
        previous_nodes = previous_graph.get("nodes", [])
        previous_completeness = previous_graph.get("completeness", {})
        previous_is_complete = (
            bool(previous_nodes)
            and not (
                isinstance(previous_completeness, dict)
                and previous_completeness.get("complete") is False
            )
        )
        if previous_is_complete:
            return {
                "persisted": False,
                "partial": True,
                "retained_previous_graph": True,
                "reason": "graph_incomplete",
                "profile_id": profile.id,
                "profile_key": profile.profile_key,
                "scan_count": int(profile.scan_count or 0),
                "graph_summary": previous_graph.get("summary", {}),
                "graph_completeness": graph.get("completeness", {}),
            }
        if len(nodes) < 2 or not edges:
            return {
                "persisted": False,
                "partial": True,
                "retained_previous_graph": True,
                "reason": "no_usable_graph",
                "profile_id": profile.id,
                "profile_key": profile.profile_key,
                "scan_count": int(profile.scan_count or 0),
                "graph_summary": previous_graph.get("summary", {}),
                "graph_completeness": graph.get("completeness", {}),
            }
    else:
        if len(nodes) < 2 or not edges:
            return {
                "persisted": False,
                "partial": True,
                "reason": "no_usable_graph",
                "graph_summary": graph.get("summary", {}),
                "graph_completeness": graph.get("completeness", {}),
            }
        previous_graph = {}
        now = _now()
        profile = SiteProfile(
            owner_id=int(scan.user_id),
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
            db.session.rollback()
            scan = db.session.get(Scan, scan_id)
            if scan is None:
                raise
            profile = db.session.execute(profile_query).scalar_one_or_none()
            if profile is None:
                raise
            try:
                previous_graph = json.loads(profile.graph_json or "{}")
            except (TypeError, ValueError):
                previous_graph = {}
            if not isinstance(previous_graph, dict):
                previous_graph = {}
            previous_nodes = previous_graph.get("nodes", [])
            previous_completeness = previous_graph.get("completeness", {})
            if (
                previous_nodes
                and not (
                    isinstance(previous_completeness, dict)
                    and previous_completeness.get("complete") is False
                )
            ):
                return {
                    "persisted": False,
                    "partial": True,
                    "retained_previous_graph": True,
                    "reason": "graph_incomplete",
                    "profile_id": profile.id,
                    "profile_key": profile.profile_key,
                    "scan_count": int(profile.scan_count or 0),
                    "graph_summary": previous_graph.get("summary", {}),
                    "graph_completeness": graph.get("completeness", {}),
                }

    old_nodes = previous_graph.get("nodes", [])
    old_edges = previous_graph.get("edges", [])
    merged_nodes = {
        str(item.get("key")): item
        for item in old_nodes
        if isinstance(item, dict) and item.get("key")
    }
    merged_nodes.update({str(item["key"]): item for item in nodes})
    merged_edges = {
        str(item.get("key")): item
        for item in old_edges
        if isinstance(item, dict) and item.get("key")
    }
    merged_edges.update({str(item["key"]): item for item in edges})
    node_list = list(merged_nodes.values())
    node_keys = set(merged_nodes)
    edge_list = [
        item for item in merged_edges.values()
        if str(item.get("source_key") or "") in node_keys
        and str(item.get("target_key") or "") in node_keys
    ]

    merged_graph = dict(graph)
    merged_graph["nodes"] = node_list
    merged_graph["edges"] = edge_list
    summary = dict(graph.get("summary") or {})
    counts = {}
    for node in node_list:
        asset_type = str(node.get("type") or "unknown")
        counts[asset_type] = counts.get(asset_type, 0) + 1
    summary.update({
        "node_count": len(node_list),
        "edge_count": len(edge_list),
        "counts_by_type": counts,
        "findings": counts.get("finding", 0),
    })
    merged_graph["summary"] = summary

    current_completeness = graph.get("completeness", {})
    if not isinstance(current_completeness, dict):
        current_completeness = {}
    previous_was_partial = bool(
        previous_graph
        and isinstance(previous_graph.get("completeness"), dict)
        and previous_graph["completeness"].get("complete") is False
    )
    merged_completeness = dict(current_completeness)
    merged_completeness["complete"] = (
        current_completeness.get("complete") is True and not previous_was_partial
    )
    merged_completeness["partial_reason"] = (
        "scan_partial" if final_status == "partial"
        else "graph_truncated_or_relationship_incomplete"
    )
    merged_graph["completeness"] = merged_completeness
    merged_graph["assessment_status"] = final_status
    merged_graph["fingerprint"] = _hash({
        "nodes": sorted(merged_nodes),
        "edges": sorted(item.get("key", "") for item in edge_list),
    })

    now = _now()
    existing_assets = {
        item.asset_key: item
        for item in db.session.execute(
            select(SiteAsset).where(SiteAsset.profile_id == profile.id)
        ).scalars().all()
    }
    for node in node_list:
        asset_key = str(node["key"])
        existing = existing_assets.get(asset_key)
        if existing is None:
            db.session.add(SiteAsset(
                profile_id=profile.id,
                asset_key=asset_key,
                asset_type=str(node.get("type") or "unknown")[:48],
                locator=str(node.get("locator") or "")[:2048],
                fingerprint=str(node.get("fingerprint") or "")[:64],
                state="active",
                attributes_json=_json(node.get("attributes", {})),
                first_seen=now,
                last_seen=now,
            ))
        else:
            existing.asset_type = str(node.get("type") or "unknown")[:48]
            existing.locator = str(node.get("locator") or "")[:2048]
            existing.fingerprint = str(node.get("fingerprint") or "")[:64]
            existing.state = "active"
            existing.attributes_json = _json(node.get("attributes", {}))
            existing.last_seen = now

    existing_relations = {
        item.relation_key: item
        for item in db.session.execute(
            select(SiteRelation).where(SiteRelation.profile_id == profile.id)
        ).scalars().all()
    }
    for edge in edge_list:
        relation_key = str(edge["key"])
        existing = existing_relations.get(relation_key)
        if existing is None:
            db.session.add(SiteRelation(
                profile_id=profile.id,
                relation_key=relation_key,
                source_asset_key=str(edge.get("source_key") or ""),
                target_asset_key=str(edge.get("target_key") or ""),
                relation_type=str(edge.get("type") or "related")[:48],
                attributes_json=_json(edge.get("attributes", {})),
                first_seen=now,
                last_seen=now,
            ))
        else:
            existing.attributes_json = _json(edge.get("attributes", {}))
            existing.last_seen = now

    profile.graph_fingerprint = merged_graph["fingerprint"]
    profile.graph_json = _json(merged_graph)
    profile.scan_count = int(profile.scan_count or 0) + 1
    profile.last_scan_id = scan_id
    profile.last_scan_status = "partial"
    profile.last_scan_at = now
    profile.updated_at = now
    db.session.commit()

    return {
        "persisted": True,
        "partial": True,
        "reason": "partial_graph_saved",
        "profile_id": profile.id,
        "profile_key": profile.profile_key,
        "canonical_origin": profile.canonical_origin,
        "scan_count": int(profile.scan_count),
        "graph_summary": merged_graph["summary"],
        "graph_fingerprint": merged_graph["fingerprint"],
        "graph_completeness": merged_graph["completeness"],
        "delta": {
            "new_assets": len(nodes),
            "changed_assets": 0,
            "unchanged_assets": 0,
            "removed_assets_inferred": 0,
        },
        "learning": {
            "is_returning_site": int(profile.scan_count or 0) > 1,
            "module_memories_updated": 0,
            "finding_memories_updated": 0,
            "raw_payloads_persisted": False,
            "request_bodies_persisted": False,
            "credential_values_persisted": False,
        },
    }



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
    if final_status not in {"completed", "partial"}:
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
        final_status == "partial"
        or not isinstance(graph_completeness, dict)
        or graph_completeness.get("complete") is not True
    ):
        return _persist_partial_site_graph(scan, identity, graph, final_status)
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
    finding_nodes_by_id = {}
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
        finding_id = str(attributes.get("finding_id") or "")
        if finding_id:
            finding_nodes_by_id[finding_id] = node

    # Persist task-level feedback without request data or submitted input values.
    context_results = results.get("context", {})
    context_results = context_results if isinstance(context_results, dict) else {}
    task_ledger = context_results.get("adaptive_task_execution_ledger", [])
    if isinstance(task_ledger, list):
        # Persist only real assessment outcomes. A task that was merely
        # discovered, unmatched, or left outside the execution budget must not
        # overwrite a prior verified result for the same task identity.
        allowed_task_states = {
            "assessed_no_anomaly", "behavioral_anomaly", "inconclusive",
            "partially_assessed",
        }
        for entry in task_ledger[:300]:
            if not isinstance(entry, dict):
                continue
            task_id = str(entry.get("task_id") or "")[:32]
            asset_key = str(entry.get("target_asset_key") or "")[:64]
            family = str(entry.get("family") or "")[:64]
            result_state = str(entry.get("result_state") or "")[:32]
            target_fingerprint = str(entry.get("target_fingerprint") or "")[:64]
            evidence_fingerprint = str(entry.get("evidence_fingerprint") or "")[:64]
            if (
                not task_id or not asset_key or not target_fingerprint
                or result_state not in allowed_task_states
            ):
                continue
            safe = sanitise_url(
                str(entry.get("target_locator") or ""),
                target_url,
                identity["scope_hosts"],
                _scope_ports(target_url, options or {}),
            )
            if not safe:
                continue
            memory_key = _hash(f"adaptive_task|{task_id}")
            existing_memory = db.session.execute(
                select(SiteTestMemory).where(
                    SiteTestMemory.profile_id == profile.id,
                    SiteTestMemory.memory_key == memory_key,
                )
            ).scalar_one_or_none()
            next_review_at = None
            if result_state == "assessed_no_anomaly":
                prior_clean_count = (
                    int(existing_memory.observation_count or 0)
                    if existing_memory is not None
                    and existing_memory.result_state == "assessed_no_anomaly"
                    else 0
                )
                clean_intervals = (24, 72, 168, 336)
                next_review_at = now + timedelta(
                    hours=clean_intervals[min(prior_clean_count, len(clean_intervals) - 1)]
                )
            elif result_state == "behavioral_anomaly":
                next_review_at = now + timedelta(hours=12)
            metadata = {
                "task_id": task_id,
                "family": family,
                "locator": safe["locator"][:2048],
                "matched_points": max(0, min(1000, int(entry.get("matched_points", 0) or 0))),
                "selected_points": max(0, min(1000, int(entry.get("selected_points", 0) or 0))),
                "tested_points": max(0, min(1000, int(entry.get("tested_points", 0) or 0))),
                "requests_sent": max(0, min(10000, int(entry.get("requests_sent", 0) or 0))),
                "priority_score": max(0, min(100, int(entry.get("priority_score", 0) or 0))),
                "point_fingerprints": [
                    str(value)[:64]
                    for value in (entry.get("point_fingerprints", []) or [])[:20]
                    if value
                ],
                "input_fingerprint": str(entry.get("input_fingerprint") or "")[:64],
                "behavior_fingerprint": str(entry.get("behavior_fingerprint") or "")[:64],
                "tested_point_fingerprints": [
                    str(value)[:64]
                    for value in (
                        entry.get("tested_point_fingerprints", [])
                        if isinstance(entry.get("tested_point_fingerprints", []), list)
                        else []
                    )[:500]
                    if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                ],
                "coverage_complete": bool(entry.get("coverage_complete", False)),
                "tracking_truncated": bool(entry.get("tracking_truncated", False)),
            }
            _upsert_memory(profile.id, scan_id, memory_key, {
                "memory_type": "adaptive_task",
                "module_name": "AdaptiveBehaviorModule",
                "asset_key": asset_key,
                "result_state": result_state,
                "target_fingerprint": target_fingerprint,
                "evidence_fingerprint": evidence_fingerprint,
                "next_review_at": next_review_at,
                "metadata_json": _json(metadata),
            })

    for finding in (results.get("vulnerabilities", []) or [])[:500]:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence", {})
        evidence = evidence if isinstance(evidence, dict) else {}
        asset_linkage = finding.get("asset_linkage", {})
        asset_linkage = asset_linkage if isinstance(asset_linkage, dict) else {}
        raw_locator = (
            asset_linkage.get("locator")
            or finding.get("request_locator")
            or evidence.get("url")
            or evidence.get("vulnerable_url")
            or evidence.get("endpoint_url")
            or evidence.get("request_url")
            or ""
        )
        safe = sanitise_url(
            str(raw_locator or ""),
            target_url,
            identity["scope_hosts"],
            _scope_ports(target_url, options or {}),
        )
        name = str(finding.get("name") or "Finding")[:120]
        cwe = str(finding.get("cwe") or "")[:20]
        locator = safe["locator"] if safe else identity["canonical_origin"] + "/"
        finding_id = str(finding.get("finding_id") or "")[:40]
        asset = finding_nodes_by_id.get(finding_id) if finding_id else None
        if asset is None:
            asset = finding_nodes_by_identity.get((locator, cwe, name.casefold()))
        asset_key = asset["key"] if asset else ""
        severity = str(finding.get("severity") or "Info")[:20]
        try:
            confidence = round(float(finding.get("confidence")), 3)
        except (TypeError, ValueError):
            confidence = 0.0
        result_state = "confirmed" if confidence >= 0.85 else "candidate"
        raw_sources = finding.get("source_modules", [])
        if not isinstance(raw_sources, (list, tuple, set)):
            raw_sources = []
        if finding.get("source_module"):
            raw_sources = list(raw_sources) + [finding.get("source_module")]
        source_modules = sorted({
            str(value).strip()[:96]
            for value in raw_sources
            if isinstance(value, str)
            and value.strip()
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", value.strip())
        })[:12]
        primary_source = source_modules[0] if source_modules else ""
        identity_key = str(finding.get("identity_key") or finding_id or "")[:64]
        memory_key = _hash(
            f"finding|{identity_key}"
            if identity_key else f"finding|{cwe}|{name.casefold()}|{asset_key}"
        )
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
            "module_name": primary_source,
            "asset_key": asset_key or None,
            "result_state": result_state,
            "target_fingerprint": asset["fingerprint"] if asset else graph["fingerprint"],
            "evidence_fingerprint": evidence_fingerprint,
            "next_review_at": now + timedelta(days=7 if severity in {"Critical", "High"} else 14),
            "metadata_json": _json({
                "name": name,
                "finding_id": finding_id or None,
                "identity_key": identity_key or None,
                "request_reference": str(finding.get("request_reference") or "")[:40] or None,
                "evidence_refs": [
                    item for item in (finding.get("evidence_refs", []) or [])
                    if isinstance(item, dict)
                ][:20],
                "cwe": cwe,
                "severity": severity,
                "confidence": confidence,
                "locator": locator,
                "source_modules": source_modules,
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

    adaptive_test_plan = {}
    adaptive_behavior_summary = {}
    adaptive_task_execution_ledger = []
    if profile.last_scan_id:
        source_scan = db.session.get(Scan, profile.last_scan_id)
        if source_scan is not None and int(source_scan.user_id) == int(owner_id):
            try:
                source_results = json.loads(source_scan.results or "{}")
            except (TypeError, ValueError):
                source_results = {}
            if isinstance(source_results, dict):
                # Expose only allow-listed numeric execution telemetry from the
                # same owner-scoped completed scan; never return raw point data.
                context_results = source_results.get("context", {})
                if isinstance(context_results, dict):
                    candidate_ledger = context_results.get("adaptive_task_execution_ledger", [])
                    if isinstance(candidate_ledger, list):
                        state_labels = {
                            "assessed_no_anomaly", "behavioral_anomaly", "inconclusive",
                            "partially_assessed", "matched_not_selected", "no_matching_input",
                        }
                        for item in candidate_ledger[:300]:
                            if not isinstance(item, dict):
                                continue
                            state = str(item.get("result_state") or "")
                            if state not in state_labels:
                                continue
                            adaptive_task_execution_ledger.append({
                                "task_id": str(item.get("task_id") or "")[:32],
                                "family": str(item.get("family") or "")[:64],
                                "target_asset_key": str(item.get("target_asset_key") or "")[:64],
                                "target_locator": str(item.get("target_locator") or "")[:2048],
                                "result_state": state,
                                "priority_score": max(0, min(100, int(item.get("priority_score", 0) or 0))),
                                "matched_points": max(0, min(1000, int(item.get("matched_points", 0) or 0))),
                                "selected_points": max(0, min(1000, int(item.get("selected_points", 0) or 0))),
                                "tested_points": max(0, min(1000, int(item.get("tested_points", 0) or 0))),
                                "requests_sent": max(0, min(10000, int(item.get("requests_sent", 0) or 0))),
                                "last_tested_at": str(item.get("last_tested_at") or "")[:40] or None,
                            })
                    candidate_runtime = context_results.get("adaptive_behavior_summary", {})
                    if isinstance(candidate_runtime, dict):
                        for field in (
                            "adaptive_plan_read_only_tasks",
                            "adaptive_tasks_supported",
                            "adaptive_tasks_matched",
                            "adaptive_tasks_queued",
                            "adaptive_tasks_assessed",
                            "adaptive_tasks_clean",
                            "adaptive_tasks_anomalous",
                            "adaptive_tasks_inconclusive",
                            "adaptive_tasks_deferred",
                            "adaptive_plan_deferred_tasks",
                            "deferred_points_skipped",
                            "planned_points_matched",
                            "planned_points_selected",
                            "planned_points_tested",
                            "input_points_found",
                            "input_points_tested",
                            "probes_sent",
                            "requests_sent",
                            "skipped_sensitive",
                            "skipped_high_risk_route",
                            "skipped_stateful",
                            "skipped_out_of_scope",
                            "candidate_count",
                            "confirmed_anomalies",
                        ):
                            try:
                                adaptive_behavior_summary[field] = max(
                                    0, min(1000000, int(candidate_runtime.get(field, 0) or 0))
                                )
                            except (TypeError, ValueError, OverflowError):
                                adaptive_behavior_summary[field] = 0
                        adaptive_behavior_summary["adaptive_plan_status"] = str(
                            candidate_runtime.get("adaptive_plan_status") or "unavailable"
                        )[:32]
                        adaptive_behavior_summary["plan_driven_point_ordering"] = (
                            candidate_runtime.get("plan_driven_point_ordering") is True
                        )
                site_results = source_results.get("site_intelligence", {})
                if isinstance(site_results, dict):
                    candidate_plan = site_results.get("adaptive_test_plan", {})
                    if isinstance(candidate_plan, dict):
                        # Expose only bounded, sanitized recommendation metadata.
                        adaptive_test_plan = {
                            "version": candidate_plan.get("version", 1),
                            "status": str(candidate_plan.get("status") or "unavailable")[:32],
                            "strategy": str(candidate_plan.get("strategy") or "")[:80],
                            "execution_performed": False,
                            "summary": candidate_plan.get("summary", {})
                            if isinstance(candidate_plan.get("summary"), dict) else {},
                            "tasks": [
                                {
                                    "id": str(item.get("id") or "")[:32],
                                    "family": str(item.get("family") or "")[:64],
                                    "target_type": str(item.get("target_type") or "")[:48],
                                    "target_locator": str(item.get("target_locator") or "")[:2048],
                                    "target_label": str(item.get("target_label") or "")[:120],
                                    "method": str(item.get("method") or "")[:12],
                                    "priority_score": max(0, min(100, int(item.get("priority_score") or 0))),
                                    "priority_band": str(item.get("priority_band") or "normal")[:16],
                                    "decision": str(item.get("decision") or "passive_review")[:40],
                                    "approval_required": bool(item.get("approval_required")),
                                    "execution_performed": False,
                                    "reasons": [
                                        str(reason)[:180]
                                        for reason in (item.get("reasons", []) or [])[:8]
                                    ],
                                    "approval_reasons": [
                                        str(reason)[:180]
                                        for reason in (item.get("approval_reasons", []) or [])[:5]
                                    ],
                                    "candidate_modules": [
                                        str(name)[:96]
                                        for name in (item.get("candidate_modules", []) or [])[:8]
                                    ],
                                    "memory": {
                                        "previous_state": str((item.get("memory") or {}).get("previous_state") or "")[:32],
                                        "observation_count": max(0, min(1000000, int((item.get("memory") or {}).get("observation_count", 0) or 0))),
                                        "same_target_fingerprint": bool((item.get("memory") or {}).get("same_target_fingerprint")),
                                        "same_evidence_fingerprint": bool((item.get("memory") or {}).get("same_evidence_fingerprint")),
                                        "due": bool((item.get("memory") or {}).get("due", True)),
                                        "last_tested_at": str((item.get("memory") or {}).get("last_tested_at") or "")[:40] or None,
                                    },
                                    "deferred_reason": str(item.get("deferred_reason") or "")[:64] or None,
                                }
                                for item in (candidate_plan.get("tasks", []) or [])[:300]
                                if isinstance(item, dict)
                            ],
                        }

    return {
        "id": profile.id,
        "origin": profile.canonical_origin,
        "scan_count": profile.scan_count,
        "last_scan_at": profile.last_scan_at.isoformat() if profile.last_scan_at else None,
        "graph_fingerprint": profile.graph_fingerprint,
        "graph": graph,
        "adaptive_test_plan": adaptive_test_plan,
        "adaptive_behavior_summary": adaptive_behavior_summary,
        "adaptive_task_execution_ledger": adaptive_task_execution_ledger,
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
