"""Validation helpers for separately authorized, path-scoped critical-route checks."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from .site_intelligence import sanitise_url


_UNSAFE_ACTION_SEGMENTS = {
    "create", "update", "delete", "remove", "destroy", "transfer",
    "checkout", "purchase", "unsubscribe", "revoke", "logout", "reset",
    "upload", "submit", "confirm", "approve", "disable", "enable",
    "cancel", "restore", "import", "archive", "publish", "withdraw",
    "deposit", "payout",
}


class CriticalRouteTestError(ValueError):
    """Raised when a requested active test is not safe or not within the inventory."""


def _candidate_ports(graph: dict, selected_node: dict) -> set[int]:
    ports = {80, 443}
    for node in graph.get("nodes", []):
        if not isinstance(node, dict):
            continue
        locator = str(node.get("locator") or "")
        if "://" not in locator:
            continue
        try:
            port = urlsplit(locator).port
        except ValueError:
            port = None
        if port:
            ports.add(int(port))
    try:
        port = urlsplit(str(selected_node.get("locator") or "")).port
    except ValueError:
        port = None
    if port:
        ports.add(int(port))
    return ports


def validate_critical_route_test_target(
    graph: dict,
    canonical_origin: str,
    route_key: str,
    candidate_url: str,
) -> dict:
    """Validate ownership-independent route identity and prohibit state-changing paths."""
    if not isinstance(graph, dict):
        raise CriticalRouteTestError("The site graph is not available.")
    completeness = graph.get("completeness", {})
    if not isinstance(completeness, dict) or completeness.get("complete") is not True:
        raise CriticalRouteTestError("Active tests require a complete, validated site graph.")

    node = next(
        (
            item for item in graph.get("nodes", [])
            if isinstance(item, dict) and str(item.get("key") or "") == str(route_key)
        ),
        None,
    )
    if node is None or node.get("type") not in {"route", "api_endpoint"}:
        raise CriticalRouteTestError("Select an inventoried route or API endpoint.")
    attributes = node.get("attributes", {})
    if not isinstance(attributes, dict):
        attributes = {}
    if attributes.get("route_risk") not in {"critical", "high"}:
        raise CriticalRouteTestError("The selected endpoint is not classified as critical or high risk.")

    categories = set(attributes.get("route_risk_categories") or [])
    if "state_changing_action" in categories:
        raise CriticalRouteTestError(
            "This route is associated with a state-changing action and is not eligible for automatic active testing."
        )

    target = str(candidate_url or "").strip()
    if not target or len(target) > 4096:
        raise CriticalRouteTestError("Enter the exact authorized URL for this route.")
    parsed = urlsplit(target)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise CriticalRouteTestError("Only absolute HTTP(S) route URLs are accepted.")

    path_segments = {
        segment.casefold()
        for segment in parsed.path.replace(".", "/").split("/")
        if segment and segment not in {"json", "xml", "html"}
    }
    if path_segments.intersection(_UNSAFE_ACTION_SEGMENTS):
        raise CriticalRouteTestError(
            "The path contains a state-changing action marker; active testing remains disabled."
        )

    allowed_hosts = {
        str(item.get("locator") or "").casefold()
        for item in graph.get("nodes", [])
        if isinstance(item, dict) and item.get("type") == "host" and item.get("locator")
    }
    selected_locator = str(node.get("locator") or "")
    selected_host = (urlsplit(selected_locator).hostname or "").casefold()
    if not selected_host or selected_host not in allowed_hosts:
        raise CriticalRouteTestError("The endpoint host is not present in the authorized site inventory.")

    allowed_ports = _candidate_ports(graph, node)
    safe = sanitise_url(target, canonical_origin, allowed_hosts, allowed_ports)
    if not safe or safe.get("locator") != selected_locator:
        raise CriticalRouteTestError(
            "The entered URL does not match the selected inventoried route, host, scheme, and port."
        )

    allowed_query_names = {
        str(item) for item in attributes.get("query_parameter_names", [])
        if isinstance(item, str) and item
    }
    submitted_query_names = {
        key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)
    }
    if submitted_query_names - allowed_query_names:
        raise CriticalRouteTestError(
            "Only query parameter names already observed for this route may be tested."
        )
    if any(
        token in key.casefold()
        for key in submitted_query_names
        for token in ("password", "token", "secret", "session", "cookie", "authorization", "csrf", "key")
    ):
        raise CriticalRouteTestError("Sensitive query parameters cannot be included in active tests.")

    return {
        "node": node,
        "locator": selected_locator,
        "host": safe["host"],
        "path": safe["path"],
        "query_parameter_names": sorted(submitted_query_names),
        "route_risk": attributes.get("route_risk"),
        "route_risk_categories": sorted(categories),
        "active_test_policy": attributes.get("active_test_policy"),
    }
