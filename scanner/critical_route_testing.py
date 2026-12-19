"""Validation helpers for separately authorized, path-scoped critical-route checks."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .site_intelligence import sanitise_url


_UNSAFE_ACTION_SEGMENTS = {
    "create", "update", "delete", "remove", "destroy", "transfer",
    "checkout", "purchase", "unsubscribe", "revoke", "logout", "reset",
    "upload", "submit", "confirm", "approve", "disable", "enable",
    "cancel", "restore", "import", "archive", "publish", "withdraw",
    "deposit", "payout", "activate", "deactivate", "grant", "invite",
    "execute", "invoke", "run", "save", "start", "stop",
}


_MAX_JSON_PATH_ARRAY_INDEX = 32


_SENSITIVE_FIELD_NAME = re.compile(
    r"(?i)(?:password|passwd|secret|token|authorization|credential|cookie|session|"
    r"api[_-]?key|private[_-]?key|signature|otp|totp|csrf|xsrf|email|phone|"
    r"address|ssn|dob|access[_-]?key)"
)


class CriticalRouteTestError(ValueError):
    """Raised when a requested active test is not safe or not within the inventory."""


def _candidate_ports(graph: dict, selected_node: dict) -> set[int]:
    """Permit only default ports and the exact non-default port of this route."""
    ports = {80, 443}
    try:
        selected_port = urlsplit(str(selected_node.get("locator") or "")).port
    except ValueError:
        selected_port = None
    if selected_port:
        ports.add(int(selected_port))
    return ports


_BATCH_SAFE_ROUTE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
_READ_ONLY_OPERATION_TYPES = frozenset({"query", "read", "read_only", "readonly"})


def _is_explicit_read_only_operation(attributes: dict) -> bool:
    if not isinstance(attributes, dict):
        return False
    operation_type = str(attributes.get("operation_type") or "").strip().casefold()
    return attributes.get("read_only") is True or operation_type in _READ_ONLY_OPERATION_TYPES


def _post_method_contract(graph: dict, node: dict) -> dict:
    """Return POST evidence derived from this endpoint's API contract and forms."""
    route_key = str(node.get("key") or "")
    route_locator = str(node.get("locator") or "")
    operation_keys = set()
    for edge in graph.get("edges", []) if isinstance(graph.get("edges"), list) else []:
        if (
            isinstance(edge, dict)
            and edge.get("type") == "supports_operation"
            and str(edge.get("source_key") or "") == route_key
        ):
            operation_keys.add(str(edge.get("target_key") or ""))

    operations = []
    for operation in graph.get("nodes", []):
        if (
            not isinstance(operation, dict)
            or operation.get("type") != "api_operation"
            or str(operation.get("key") or "") not in operation_keys
        ):
            continue
        attributes = operation.get("attributes", {})
        if isinstance(attributes, dict) and str(attributes.get("method") or "").upper() == "POST":
            operations.append({
                "read_only": _is_explicit_read_only_operation(attributes),
                "operation_id": str(attributes.get("operation_id") or "")[:120],
                "source": str(attributes.get("source") or "")[:32],
            })

    forms = []
    for form_node in graph.get("nodes", []):
        if (
            not isinstance(form_node, dict)
            or form_node.get("type") != "form"
            or not str(form_node.get("locator") or "").startswith(route_locator + "|")
        ):
            continue
        attributes = form_node.get("attributes", {})
        if (
            not isinstance(attributes, dict)
            or str(attributes.get("method") or "GET").upper() != "POST"
        ):
            continue
        fields = attributes.get("fields", [])
        fields = fields if isinstance(fields, list) else []
        has_testable_input = any(
            isinstance(field, dict)
            and str(field.get("name") or "").strip()
            and not _SENSITIVE_FIELD_NAME.search(str(field.get("name") or ""))
            and str(field.get("location") or "body").casefold() in {"query", "body"}
            for field in fields
        )
        forms.append({
            "read_only": _is_explicit_read_only_operation(attributes),
            "has_testable_input": has_testable_input,
            "operation_id": str(attributes.get("operation_id") or "")[:120],
            "source": str(attributes.get("source") or "")[:32],
        })

    evidence = operations + forms
    testable_read_only_form = any(
        item["read_only"] and item.get("has_testable_input") for item in forms
    )
    return {
        "present": bool(evidence),
        "has_testable_form": testable_read_only_form,
        "allowed": (
            bool(evidence)
            and all(item["read_only"] for item in evidence)
            and testable_read_only_form
        ),
        "operations": operations,
        "forms": forms,
    }


def build_critical_route_batch_plan(
    graph: dict,
    canonical_origin: str,
    *,
    max_routes: int = 5,
) -> dict:
    """Build a bounded plan from the current, complete graph without sending requests.

    GET/HEAD/OPTIONS are eligible by method. POST is eligible only when the
    current graph explicitly marks every observed POST API operation or form
    for this exact endpoint as read-only.
    """
    if not isinstance(graph, dict):
        raise CriticalRouteTestError("The application graph is unavailable.")
    completeness = graph.get("completeness", {})
    if not isinstance(completeness, dict) or completeness.get("complete") is not True:
        raise CriticalRouteTestError("Automatic route tests require a complete, validated application graph.")

    try:
        limit = max(1, min(int(max_routes), 10))
    except (TypeError, ValueError, OverflowError):
        limit = 5

    candidates = [
        node for node in graph.get("nodes", [])
        if isinstance(node, dict)
        and node.get("type") in {"route", "api_endpoint"}
        and isinstance(node.get("attributes"), dict)
        and node["attributes"].get("route_risk") in {"critical", "high"}
    ]
    candidates.sort(key=lambda node: (
        0 if node.get("attributes", {}).get("route_risk") == "critical" else 1,
        str(node.get("locator") or ""),
        str(node.get("key") or ""),
    ))

    eligible = []
    skipped = []
    seen_locators = set()

    def skip(node, reason_code, reason, method=None):
        record = {
            "route_key": str(node.get("key") or "")[:180],
            "route_locator": str(node.get("locator") or "")[:2048],
            "route_risk": str((node.get("attributes") or {}).get("route_risk") or "")[:24],
            "status": "skipped",
            "reason_code": reason_code,
            "reason": reason[:180],
        }
        if method:
            record["method"] = str(method).upper()[:12]
        skipped.append(record)

    for node in candidates:
        attributes = node.get("attributes", {})
        route_key = str(node.get("key") or "").strip()
        locator = str(node.get("locator") or "").strip()
        if not route_key or not locator:
            skip(node, "route_identity_missing", "The inventory entry has no stable route key or locator.")
            continue

        categories = set(attributes.get("route_risk_categories") or [])
        if "state_changing_action" in categories:
            skip(node, "state_changing_route", "State-changing routes are excluded from automatic active tests.")
            continue

        raw_methods = (
            attributes.get("http_methods")
            or attributes.get("methods")
            or attributes.get("observed_method")
            or attributes.get("method")
        )
        if isinstance(raw_methods, str):
            methods = {raw_methods.strip().upper()} if raw_methods.strip() else set()
        elif isinstance(raw_methods, (list, tuple, set)):
            methods = {str(item).strip().upper() for item in raw_methods if str(item).strip()}
        else:
            methods = set()

        related_operation_methods = {
            str(item.get("attributes", {}).get("method") or "").strip().upper()
            for edge in graph.get("edges", []) if isinstance(graph.get("edges"), list)
            if isinstance(edge, dict)
            and edge.get("type") == "supports_operation"
            and str(edge.get("source_key") or "") == route_key
            for item in graph.get("nodes", []) if isinstance(item, dict)
            and item.get("type") == "api_operation"
            and str(item.get("key") or "") == str(edge.get("target_key") or "")
            and isinstance(item.get("attributes"), dict)
        }
        methods.update(method for method in related_operation_methods if method)
        if node.get("type") == "route" and not methods:
            # Discovered page routes originate from normal GET crawling unless
            # an explicit method inventory says otherwise.
            methods = {"GET"}
        if node.get("type") == "api_endpoint" and not methods:
            skip(node, "http_method_not_observed", "The API route has no observed HTTP method; automatic testing requires method evidence.")
            continue

        post_contract = _post_method_contract(graph, node) if "POST" in methods else {
            "present": False, "allowed": False, "has_testable_form": False,
            "operations": [], "forms": [],
        }
        eligible_methods = methods.intersection(_BATCH_SAFE_ROUTE_METHODS)
        method_exclusion_recorded = False
        if "POST" in eligible_methods and not post_contract["allowed"]:
            eligible_methods.discard("POST")
            all_post_metadata_read_only = bool(post_contract.get("present")) and all(
                item.get("read_only")
                for item in post_contract.get("operations", []) + post_contract.get("forms", [])
            )
            post_reason = (
                "Read-only POST contract has no observed non-sensitive input fields."
                if all_post_metadata_read_only
                else "POST was discovered, but its API operation or form is not explicitly declared read-only."
            )
            skip(
                node,
                "post_no_testable_inputs" if all_post_metadata_read_only else "post_missing_read_only_contract",
                post_reason,
                method="POST",
            )
            method_exclusion_recorded = True
        unsupported_methods = methods - _BATCH_SAFE_ROUTE_METHODS
        for unsupported_method in sorted(unsupported_methods):
            skip(
                node,
                "http_method_not_safe_for_batch",
                "Automatic batch testing does not send state-changing or unsupported HTTP methods.",
                method=unsupported_method,
            )
            method_exclusion_recorded = True
        if not eligible_methods:
            if not method_exclusion_recorded:
                skip(
                    node,
                    "no_safe_http_method",
                    "No GET/HEAD/OPTIONS or contract-verified read-only POST method is eligible for this route.",
                )
            continue

        try:
            selected = validate_critical_route_test_target(
                graph, canonical_origin, route_key, locator
            )
        except CriticalRouteTestError as exc:
            skip(node, "route_policy_rejected", str(exc))
            continue

        selected_locator = str(selected.get("locator") or locator)
        selected["observed_forms"] = [
            form for form in selected.get("observed_forms", [])
            if isinstance(form, dict)
            and (
                str(form.get("method") or "GET").upper() in {"GET", "HEAD", "OPTIONS"}
                or (
                    str(form.get("method") or "").upper() == "POST"
                    and form.get("read_only") is True
                    and post_contract.get("allowed") is True
                )
            )
        ]
        selected["post_contract"] = {
            "eligible": bool(post_contract.get("allowed")),
            "read_only_operations": [
                item for item in post_contract.get("operations", [])
                if item.get("read_only")
            ],
        }
        selected["allowed_methods"] = sorted(eligible_methods if methods else {"GET"})
        if selected_locator in seen_locators:
            skip(node, "duplicate_route_inventory_entry", "An equivalent inventoried route was already included.")
            continue
        seen_locators.add(selected_locator)
        eligible.append({
            "route_key": route_key,
            "route_locator": selected_locator,
            "route_risk": str(selected.get("route_risk") or attributes.get("route_risk") or ""),
            "route_risk_categories": list(selected.get("route_risk_categories") or []),
            "selected": selected,
        })

    eligible_count = len(eligible)
    if eligible_count > limit:
        for item in eligible[limit:]:
            skipped.append({
                "route_key": item["route_key"],
                "route_locator": item["route_locator"],
                "route_risk": item["route_risk"],
                "status": "skipped",
                "reason_code": "batch_route_limit_reached",
                "reason": f"The per-scan automatic route-test limit is {limit}.",
            })
        eligible = eligible[:limit]

    return {
        "routes_discovered": len(candidates),
        "routes_eligible_before_limit": eligible_count,
        "routes_selected": len(eligible),
        "routes_skipped": len(skipped),
        "max_routes": limit,
        "eligible": eligible,
        "skipped": skipped,
    }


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
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in target):
        raise CriticalRouteTestError("Control characters are not accepted in route URLs.")
    try:
        parsed = urlsplit(target)
    except ValueError as exc:
        raise CriticalRouteTestError("The route URL is malformed.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise CriticalRouteTestError("Only absolute HTTP(S) route URLs are accepted.")

    decoded_path = unquote(parsed.path or "")
    # Some servers, proxies, and frameworks decode paths more than once. A
    # remaining encoded triplet can therefore hide separators or dot segments.
    if re.search(r"%[0-9a-f]{2}", decoded_path, re.IGNORECASE):
        raise CriticalRouteTestError("Nested percent-encoded path segments are not eligible for active testing.")
    if "\\" in decoded_path or any(part in {".", ".."} for part in decoded_path.split("/")):
        raise CriticalRouteTestError("Dot-segment or backslash paths are not eligible for active testing.")
    path_segments = {
        segment.casefold()
        for segment in decoded_path.replace(".", "/").split("/")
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
    try:
        selected_host = (urlsplit(selected_locator).hostname or "").casefold()
    except ValueError as exc:
        raise CriticalRouteTestError("The inventoried route locator is malformed.") from exc
    if not selected_host or selected_host not in allowed_hosts:
        raise CriticalRouteTestError("The endpoint host is not present in the authorized site inventory.")

    allowed_ports = _candidate_ports(graph, node)
    safe = sanitise_url(target, canonical_origin, allowed_hosts, allowed_ports)
    if not safe or safe.get("locator") != selected_locator:
        raise CriticalRouteTestError(
            "The entered URL does not match the selected inventoried route, host, scheme, and port."
        )

    # Forms are looked up by their sanitized endpoint locator, not by raw request bodies.
    form_nodes = [
        item for item in graph.get("nodes", [])
        if isinstance(item, dict)
        and item.get("type") == "form"
        and str(item.get("locator") or "").startswith(selected_locator + "|")
    ][:25]
    observed_query_names = set()
    for form_node in form_nodes:
        form_attributes = form_node.get("attributes", {})
        if not isinstance(form_attributes, dict):
            continue
        for field in form_attributes.get("fields", []) or []:
            if isinstance(field, dict) and str(field.get("location") or "").casefold() == "query":
                name = str(field.get("name") or "")
                if name:
                    observed_query_names.add(name)

    allowed_query_names = {
        str(item) for item in attributes.get("query_parameter_names", [])
        if isinstance(item, str) and item
    } | observed_query_names
    submitted_items = parse_qsl(parsed.query, keep_blank_values=True)
    submitted_query_names = {key for key, _value in submitted_items}
    if submitted_query_names - allowed_query_names:
        raise CriticalRouteTestError(
            "Only query parameter names already observed for this route or its forms may be tested."
        )
    if len(submitted_items) != len(submitted_query_names):
        raise CriticalRouteTestError("Duplicate query parameter names are not accepted in active tests.")
    if any(value != "ESSCAN_TEST" for _key, value in submitted_items):
        raise CriticalRouteTestError(
            "Use only the synthetic value ESSCAN_TEST in query parameters; real user or customer data is not accepted."
        )
    if any(
        token in key.casefold()
        for key in submitted_query_names
        for token in ("password", "token", "secret", "session", "cookie", "authorization", "csrf", "key")
    ):
        raise CriticalRouteTestError("Sensitive query parameters cannot be included in active tests.")

    def synthetic_value(field_type):
        field_type = str(field_type or "").casefold()
        if field_type in {"integer", "int", "number", "decimal", "float"}:
            return 1
        if field_type in {"boolean", "bool", "checkbox"}:
            return False
        if field_type in {"array", "list"}:
            return []
        if field_type in {"object", "dict", "json"}:
            return {}
        return "ESSCAN_TEST"

    def set_nested(body, path, value):
        """Build a bounded JSON body; reject malformed or oversized array indexes."""
        if not isinstance(body, dict) or not isinstance(path, list) or not path:
            return False
        current = body
        for index, part in enumerate(path[:-1]):
            next_part = path[index + 1]
            if isinstance(current, list):
                if (
                    isinstance(part, bool)
                    or not isinstance(part, int)
                    or part < 0
                    or part > _MAX_JSON_PATH_ARRAY_INDEX
                ):
                    return False
                while len(current) <= part:
                    current.append(None)
                if current[part] is None:
                    current[part] = [] if isinstance(next_part, int) and not isinstance(next_part, bool) else {}
                current = current[part]
            elif isinstance(current, dict):
                key = str(part)
                if key not in current or not isinstance(current[key], (dict, list)):
                    current[key] = (
                        [] if isinstance(next_part, int) and not isinstance(next_part, bool) else {}
                    )
                current = current[key]
            else:
                return False
        leaf = path[-1]
        if isinstance(current, list):
            if (
                isinstance(leaf, bool)
                or not isinstance(leaf, int)
                or leaf < 0
                or leaf > _MAX_JSON_PATH_ARRAY_INDEX
            ):
                return False
            while len(current) <= leaf:
                current.append(None)
            current[leaf] = value
        elif isinstance(current, dict):
            current[str(leaf)] = value
        else:
            return False
        return True

    observed_forms = []
    for form_node in form_nodes:
        form_attributes = form_node.get("attributes", {})
        if not isinstance(form_attributes, dict):
            continue
        method = str(form_attributes.get("method") or "GET").upper()
        if method not in {"GET", "POST"}:
            continue
        content_kind = str(form_attributes.get("content_type") or "form").casefold()
        if content_kind not in {"form", "json"}:
            continue
        inputs = []
        body_template = {}
        query_pairs = list(submitted_items)
        for field in (form_attributes.get("fields", []) or [])[:50]:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name") or "")
            location = str(field.get("location") or "body").casefold()
            field_type = str(field.get("type") or "string")[:40]
            if (
                not name
                or _SENSITIVE_FIELD_NAME.search(name)
                or location not in {"query", "body"}
                or (method == "GET" and location != "query")
            ):
                continue
            safe_json_path = None
            raw_json_path = field.get("json_path")
            if raw_json_path is not None:
                if not isinstance(raw_json_path, list) or not raw_json_path or len(raw_json_path) > 16:
                    continue
                safe_json_path = []
                for part in raw_json_path:
                    part_text = str(part)
                    if (
                        isinstance(part, bool)
                        or not isinstance(part, (str, int))
                        or not part_text
                        or len(part_text) > 100
                        or (
                            isinstance(part, int)
                            and (part < 0 or part > _MAX_JSON_PATH_ARRAY_INDEX)
                        )
                        or _SENSITIVE_FIELD_NAME.search(part_text)
                    ):
                        safe_json_path = None
                        break
                    safe_json_path.append(part)
                if not safe_json_path:
                    continue
            value = synthetic_value(field_type)
            input_field = {
                "name": name,
                "type": field_type,
                "in": location,
                "value": value,
            }
            if safe_json_path:
                input_field["json_path"] = safe_json_path
            if location == "query":
                if name not in {key for key, _value in query_pairs}:
                    query_pairs.append((name, "ESSCAN_TEST"))
            elif content_kind == "json":
                path = safe_json_path or [name]
                if not set_nested(body_template, path, value):
                    continue
            inputs.append(input_field)

        if not inputs:
            continue
        form_query = urlencode(query_pairs, doseq=True)
        form_url = urlunsplit((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            form_query,
            "",
        ))
        operation_type = str(form_attributes.get("operation_type") or "").casefold()
        explicit_read_only = (
            form_attributes.get("read_only") is True
            or operation_type in {"query", "read", "read_only", "readonly"}
        )
        observed_forms.append({
            "url": form_url,
            "method": method.lower(),
            "inputs": inputs,
            "content_type": content_kind,
            "body_content_type": str(form_attributes.get("body_content_type") or ""),
            "body_template": body_template,
            "operation_type": operation_type,
            "read_only": explicit_read_only,
            "operation_id": str(form_attributes.get("operation_id") or "")[:120],
            "source": "critical_route_inventory",
        })

    return {
        "node": node,
        "locator": selected_locator,
        "host": safe["host"],
        "path": safe["path"],
        "request_path": parsed.path or "/",
        "query_parameter_names": sorted(submitted_query_names | observed_query_names),
        "observed_forms": observed_forms,
        "route_risk": attributes.get("route_risk"),
        "route_risk_categories": sorted(categories),
        "active_test_policy": attributes.get("active_test_policy"),
    }
