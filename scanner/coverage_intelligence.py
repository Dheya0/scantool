"""Asset-level coverage intelligence for authorized web assessments.

This module consumes only sanitized graph metadata and request observations. It
never stores request values, credentials, cookies, authorization headers, or bodies.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

_MAX_ASSET_RECORDS = 2500
_MAX_TESTS_PER_ASSET = 40
_MAX_MODULE_GAPS = 30

_ENDPOINT_TYPES = {
    "route", "page", "api_endpoint", "websocket_endpoint",
    "event_stream", "rpc_endpoint",
}
_FORM_TYPES = {"form", "browser_form"}
_OPERATION_TYPES = {"api_operation", "rpc_method"}
_INPUT_TYPES = {"input_field", "api_field", "rpc_field"}
_TESTABLE_TYPES = _ENDPOINT_TYPES | _FORM_TYPES | _OPERATION_TYPES | _INPUT_TYPES
_STRUCTURAL_TYPES = {
    "site", "host", "route_group", "network_port", "technology", "protocol",
    "api_contract", "identity_provider", "api_type", "rpc_type",
    "message_channel", "workflow", "workflow_invariant", "workflow_test_case",
    "workflow_step", "browser_flow", "browser_flow_step", "dom_transition",
    "response_variation", "finding",
}
_INVENTORY_ONLY_TYPES = {
    "host", "route_group", "network_port", "technology", "protocol",
    "api_contract", "identity_provider", "api_type", "rpc_type",
    "message_channel", "workflow", "workflow_invariant", "workflow_test_case",
    "workflow_step",
}


def _safe_text(value: Any, limit: int = 160) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bounded_count(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return max(0, min(10000, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


def _normalise_names(values: Any) -> list[dict]:
    result = []
    seen = set()
    if not isinstance(values, list):
        return result
    for value in values[:120]:
        if isinstance(value, dict):
            name = _safe_text(value.get("name"), 100)
            location = _safe_text(value.get("location"), 24).casefold() or "unknown"
        else:
            name = _safe_text(value, 100)
            location = "unknown"
        marker = (name.casefold(), location)
        if not name or marker in seen:
            continue
        seen.add(marker)
        result.append({"name": name, "location": location})
    return result[:80]


def _module_gap_records(module_coverage: dict) -> list[dict]:
    states = module_coverage.get("module_states", {})
    details = module_coverage.get("module_state_details", {})
    lifecycle = module_coverage.get("module_execution_records", {})
    states = states if isinstance(states, dict) else {}
    details = details if isinstance(details, dict) else {}
    lifecycle = lifecycle if isinstance(lifecycle, dict) else {}
    gaps = []
    for name in sorted(states):
        state = _safe_text(states.get(name), 24).casefold()
        if state not in {"partial", "skipped", "failed", "timed_out", "cancelled", "queued", "unstarted"}:
            continue
        record = lifecycle.get(name, {})
        record = record if isinstance(record, dict) else {}
        gaps.append({
            "module": _safe_text(name, 96),
            "state": state,
            "reason_code": _safe_text(record.get("reason_code"), 96) or f"module_{state}",
            "reason": _safe_text(details.get(name) or record.get("reason"), 240),
        })
        if len(gaps) >= _MAX_MODULE_GAPS:
            break
    return gaps


def build_asset_coverage(
    graph: dict | None,
    request_observations: Any,
    module_coverage: dict | None = None,
) -> dict:
    """Map observed detector requests to graph assets and input points.

    A successful module lifecycle is not treated as proof that every asset was
    tested. Only detector-stage requests with a scoped asset locator contribute
    to tested coverage. Discovery-stage requests remain discovery observations.
    """
    graph = graph if isinstance(graph, dict) else {}
    module_coverage = module_coverage if isinstance(module_coverage, dict) else {}
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    nodes = nodes if isinstance(nodes, list) else []
    edges = edges if isinstance(edges, list) else []
    node_by_key = {
        _safe_text(node.get("key"), 64): node
        for node in nodes
        if isinstance(node, dict) and node.get("key")
    }

    tests_by_locator: dict[str, list[dict]] = defaultdict(list)
    attempts_by_locator: dict[str, list[dict]] = defaultdict(list)
    discovery_by_locator: dict[str, list[dict]] = defaultdict(list)
    for record in request_observations if isinstance(request_observations, list) else []:
        if not isinstance(record, dict):
            continue
        locator = _safe_text(record.get("asset_locator"), 2048)
        if not locator:
            continue
        safe_record = {
            "module": _safe_text(record.get("module"), 96) or "unknown-module",
            "stage": _safe_text(record.get("stage"), 24) or "unknown",
            "method": _safe_text(record.get("method"), 12).upper() or "ANY",
            "authentication_context": _safe_text(
                record.get("authentication_context"), 64
            ) or "unknown",
            "outcome": _safe_text(record.get("outcome"), 40) or "unknown",
            "status_code": (
                int(record["status_code"])
                if isinstance(record.get("status_code"), int)
                and 100 <= record["status_code"] <= 599 else None
            ),
            "input_names": _normalise_names(record.get("input_names", [])),
            "probe_kind": _safe_text(record.get("probe_kind"), 48) or None,
            "observed_at": _safe_text(record.get("observed_at"), 40) or None,
            "attempt_count": _bounded_count(record.get("attempt_count"), 1),
            "successful_attempt_count": _bounded_count(record.get("successful_attempt_count"), 0),
            "failed_attempt_count": _bounded_count(record.get("failed_attempt_count"), 0),
        }
        if "failed_attempt_count" not in record:
            safe_record["failed_attempt_count"] = (
                safe_record["attempt_count"]
                if safe_record["outcome"] != "response_received"
                else 0
            )
        if safe_record["stage"] == "detection":
            if safe_record["module"].casefold() in {
                "", "orchestration", "scoped-session", "unknown-module",
            }:
                continue
            attempts_by_locator[locator].append(safe_record)
            # A response, including a controlled 4xx/5xx response, proves that
            # the target received the test request. A local block or transport
            # failure is recorded as an attempt, never as completed coverage.
            successful_attempts = safe_record["successful_attempt_count"]
            if (
                successful_attempts > 0
                or (
                    safe_record["outcome"] == "response_received"
                    and safe_record["status_code"] is not None
                )
            ):
                safe_record["successful_attempt_count"] = max(
                    successful_attempts,
                    1 if safe_record["outcome"] == "response_received" and safe_record["status_code"] is not None else 0,
                )
                tests_by_locator[locator].append(safe_record)
        else:
            discovery_by_locator[locator].append(safe_record)

    # API operation, form and input nodes use a stable endpoint-locator prefix.
    # Explicit relationship edges are used as a fallback for older graph nodes.
    endpoint_by_key = {
        key: node for key, node in node_by_key.items()
        if _safe_text(node.get("type"), 48) in _ENDPOINT_TYPES
    }
    endpoint_locator_by_key = {
        key: _safe_text(node.get("locator"), 2048)
        for key, node in endpoint_by_key.items()
    }
    node_endpoint_locator = {}
    for key, node in node_by_key.items():
        asset_type = _safe_text(node.get("type"), 48)
        locator = _safe_text(node.get("locator"), 2048)
        if asset_type in _ENDPOINT_TYPES:
            node_endpoint_locator[key] = locator
        elif asset_type in _FORM_TYPES | _OPERATION_TYPES | _INPUT_TYPES:
            prefix = locator.split("|", 1)[0] if "|" in locator else locator
            node_endpoint_locator[key] = prefix

    # Carry HTTP method constraints from form/API-operation nodes to their
    # input fields. Generic crawler routes are not method-constrained because
    # a discovered page may expose both GET and state-changing API operations.
    node_method_by_key = {}
    for key, node in node_by_key.items():
        asset_type = _safe_text(node.get("type"), 48)
        attributes = node.get("attributes", {})
        attributes = attributes if isinstance(attributes, dict) else {}
        if asset_type in _FORM_TYPES | _OPERATION_TYPES | {"api_endpoint", "rpc_endpoint", "websocket_endpoint"}:
            method = _safe_text(attributes.get("method"), 12).upper()
            if method and method not in {"ANY", "UNKNOWN"}:
                node_method_by_key[key] = method

    # Correct any operation/form/input ownership from typed graph relationships.
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        source = _safe_text(edge.get("source_key"), 64)
        target = _safe_text(edge.get("target_key"), 64)
        relation = _safe_text(edge.get("type"), 48)
        if source not in node_by_key or target not in node_by_key:
            continue
        edge_attributes = edge.get("attributes", {})
        edge_attributes = edge_attributes if isinstance(edge_attributes, dict) else {}
        edge_method = _safe_text(edge_attributes.get("method"), 12).upper()
        source_method = node_method_by_key.get(source, "")
        inherited_method = (
            edge_method if edge_method and edge_method not in {"ANY", "UNKNOWN"}
            else source_method
        )
        if inherited_method and not node_method_by_key.get(target):
            node_method_by_key[target] = inherited_method
        if relation in {"supports_operation", "accepts_input", "receives_browser_form"}:
            node_endpoint_locator[target] = endpoint_locator_by_key.get(
                source, node_endpoint_locator.get(source, "")
            )
        elif relation == "contains_input":
            owner_locator = node_endpoint_locator.get(source, "")
            if owner_locator:
                node_endpoint_locator[target] = owner_locator
        elif relation in {"accepts_parameter", "defines_field"}:
            owner_locator = node_endpoint_locator.get(source, "")
            if owner_locator:
                node_endpoint_locator[target] = owner_locator

    module_gaps = _module_gap_records(module_coverage)
    module_states = module_coverage.get("module_states", {})
    module_states = module_states if isinstance(module_states, dict) else {}
    scheduled_modules = sorted({
        _safe_text(name, 96)
        for name in module_coverage.get("scheduled_modules", [])
        if _safe_text(name, 96)
    }) if isinstance(module_coverage.get("scheduled_modules", []), list) else []

    entries = []
    counts_by_type = defaultdict(lambda: {"discovered": 0, "tested": 0, "untested": 0, "not_applicable": 0})
    total_testable = tested_assets = partially_tested = untested_assets = 0
    testable_input_fields = tested_input_fields = 0
    auth_contexts = set()

    for node in nodes:
        if not isinstance(node, dict):
            continue
        asset_type = _safe_text(node.get("type"), 48)
        if not asset_type:
            continue
        if asset_type in _STRUCTURAL_TYPES and asset_type not in _INVENTORY_ONLY_TYPES:
            continue
        key = _safe_text(node.get("key"), 64)
        locator = _safe_text(node.get("locator"), 2048)
        attributes = node.get("attributes", {})
        attributes = attributes if isinstance(attributes, dict) else {}
        testable = asset_type in _TESTABLE_TYPES
        endpoint_locator = node_endpoint_locator.get(key) or (
            locator if asset_type in _ENDPOINT_TYPES else ""
        )
        observations = list(tests_by_locator.get(endpoint_locator, [])) if endpoint_locator else []
        discovery_observations = list(discovery_by_locator.get(endpoint_locator, [])) if endpoint_locator else []
        attempted_observations = list(attempts_by_locator.get(endpoint_locator, [])) if endpoint_locator else []

        method = node_method_by_key.get(key, "")
        if method and method not in {"ANY", "UNKNOWN"}:
            observations = [
                item for item in observations
                if item["method"] in {"ANY", method}
            ]
            attempted_observations = [
                item for item in attempted_observations
                if item["method"] in {"ANY", method}
            ]

        input_name = _safe_text(node.get("label"), 100).casefold()
        input_location = _safe_text(attributes.get("location"), 24).casefold()
        if asset_type in _INPUT_TYPES:
            testable_input_fields += 1
            matched = [
                item for item in observations
                if any(
                    field["name"].casefold() == input_name
                    and (
                        not input_location or field["location"] in {"unknown", input_location}
                    )
                    for field in item["input_names"]
                )
            ]
            observations_for_asset = matched
            if matched:
                tested_input_fields += 1
        else:
            observations_for_asset = observations

        unique_tests = []
        seen_tests = set()
        for observation in observations_for_asset:
            marker = (
                observation["module"], observation["method"],
                observation["authentication_context"], observation["probe_kind"],
                tuple((item["name"].casefold(), item["location"]) for item in observation["input_names"]),
            )
            if marker in seen_tests:
                continue
            seen_tests.add(marker)
            unique_tests.append(observation)

        tested = testable and bool(unique_tests)
        if asset_type in _INPUT_TYPES:
            state = "tested" if tested else "not_tested"
        elif asset_type in _FORM_TYPES and observations and not unique_tests:
            state = "partially_tested"
        elif tested:
            state = "tested"
        elif testable:
            state = "not_tested"
        else:
            state = "inventory_only"

        counts_by_type[asset_type]["discovered"] += 1
        if testable:
            total_testable += 1
            if state == "tested":
                tested_assets += 1
                counts_by_type[asset_type]["tested"] += 1
            elif state == "partially_tested":
                partially_tested += 1
                counts_by_type[asset_type]["untested"] += 1
            else:
                untested_assets += 1
                counts_by_type[asset_type]["untested"] += 1
        else:
            counts_by_type[asset_type]["not_applicable"] += 1

        for observation in unique_tests:
            auth_contexts.add(observation["authentication_context"])

        if state == "tested":
            reason_code = "detector_request_observed"
            reason = "A detection-stage request from a named engine matched this asset."
        elif state == "partially_tested":
            reason_code = "partial_asset_test"
            reason = "The endpoint was requested, but no matching input-level test was recorded for this form."
        elif state == "not_tested":
            if not scheduled_modules:
                reason_code = "no_detection_modules_scheduled"
                reason = "No detection modules were scheduled for this scan."
            else:
                # Keep the asset-level reason stable: lack of a matching target
                # request is the direct reason. Failed/skipped module reasons
                # remain explicit in relevant_module_gaps instead of masking
                # the fact that this asset itself has no test observation.
                reason_code = "no_matching_detection_request"
                reason = "No attributable detector-stage request reached this asset or input field."
        else:
            reason_code = "inventory_only_asset"
            reason = "This asset is retained as graph context and is not counted as an HTTP test target."

        entries.append({
            "asset_key": key,
            "asset_type": asset_type,
            "label": _safe_text(node.get("label"), 140),
            "locator": locator,
            "endpoint_locator": endpoint_locator,
            "testable": testable,
            "coverage_state": state,
            "reason_code": reason_code,
            "reason": reason,
            "discovery_sources": [
                _safe_text(value, 80)
                for value in attributes.get("discovery_sources", [])
                if _safe_text(value, 80)
            ][:12] if isinstance(attributes.get("discovery_sources", []), list) else (
                [_safe_text(attributes.get("source"), 80)] if attributes.get("source") else []
            ),
            "test_count": len(unique_tests),
            "tested_methods": sorted({item["method"] for item in unique_tests})[:12],
            "tested_parameters": sorted({
                field["name"] for item in unique_tests for field in item["input_names"]
            })[:80],
            "authentication_contexts": sorted({
                item["authentication_context"] for item in unique_tests
            })[:8],
            "test_observations": unique_tests[:_MAX_TESTS_PER_ASSET],
            "discovery_request_count": len(discovery_observations),
            "failed_or_blocked_attempt_count": sum(
                item["failed_attempt_count"]
                for item in attempted_observations
            ),
            "relevant_module_gaps": module_gaps[:_MAX_MODULE_GAPS] if state != "tested" else [],
        })

    entries.sort(key=lambda item: (
        not item["testable"], item["coverage_state"], item["asset_type"], item["locator"], item["asset_key"]
    ))
    completeness = (
        "not_assessed" if total_testable == 0
        else "complete" if untested_assets == 0 and partially_tested == 0
        else "partial"
    )
    coverage_percent = round(
        (tested_assets / total_testable) * 100, 1
    ) if total_testable else None

    return {
        "version": 1,
        "graph_fingerprint": _safe_text(graph.get("fingerprint"), 64),
        "status": completeness,
        "counts": {
            "graph_assets": len([node for node in nodes if isinstance(node, dict)]),
            "testable_assets": total_testable,
            "tested_assets": tested_assets,
            "partially_tested_assets": partially_tested,
            "untested_assets": untested_assets,
            "testable_input_fields": testable_input_fields,
            "tested_input_fields": tested_input_fields,
            "inventory_only_assets": sum(
                count["not_applicable"] for count in counts_by_type.values()
            ),
        },
        "coverage_percent": coverage_percent,
        "authentication_contexts_observed": sorted(auth_contexts),
        "by_asset_type": {
            key: dict(value) for key, value in sorted(counts_by_type.items())
        },
        "module_gaps": module_gaps,
        "assets": entries[:_MAX_ASSET_RECORDS],
        "assets_omitted": max(0, len(entries) - _MAX_ASSET_RECORDS),
        "limitations": [
            "A request observation proves that a detector request reached the asset; it does not prove every weakness class or every input was tested.",
            "Authentication is reported only from configured or explicitly confirmed context metadata; cookie and credential values are never retained.",
            "Discovery-only traffic is not counted as security testing.",
        ],
    }
