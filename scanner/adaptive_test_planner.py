"""Evidence-driven, non-executing assessment planner.

The planner ranks bounded review tasks from the sanitized application graph. It
never sends network traffic, creates payloads, replays workflows, or authorizes
state-changing operations. A task marked read_only_candidate is only eligible
for an already-existing module whose own safety gate permits that operation.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any

_ENDPOINT_TYPES = frozenset({
    "route", "api_endpoint", "rpc_endpoint", "websocket_endpoint", "event_stream",
})
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_TASKS = 300
_MAX_REASONS = 8

_FAMILY_MODULES = {
    "authorization_boundary_review": ("AccessControlModule",),
    "sensitive_data_boundary_review": ("AccessControlModule", "InformationDisclosureModule"),
    "business_invariant_review": ("BusinessLogicModule",),
    "graphql_query_review": ("GraphQLSecurityModule",),
    "graphql_mutation_review": ("GraphQLSecurityModule",),
    "api_input_contract_review": ("AdaptiveBehaviorModule",),
    "response_variation_review": ("AdaptiveBehaviorModule",),
    "endpoint_surface_review": ("AdaptiveBehaviorModule",),
}

_INVARIANT_FAMILY = {
    "object_ownership_and_authorization": "authorization_boundary_review",
    "price_and_amount_integrity": "business_invariant_review",
    "quantity_and_inventory": "business_invariant_review",
    "coupon_and_discount_rules": "business_invariant_review",
    "workflow_state_transitions": "business_invariant_review",
}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _tokens(value: Any) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", str(value or "").casefold()))


def _clamp_score(value: float) -> int:
    return max(0, min(100, int(round(value))))


def _node_index(nodes: list) -> dict:
    return {
        str(node.get("key")): node
        for node in nodes
        if isinstance(node, dict) and node.get("key")
    }


def build_adaptive_test_plan(
    graph: dict,
    baseline: dict | None = None,
    options: dict | None = None,
) -> dict:
    """Return deterministic, evidence-linked recommendations without executing them."""
    baseline = baseline if isinstance(baseline, dict) else {}
    options = options if isinstance(options, dict) else {}
    graph = graph if isinstance(graph, dict) else {}
    completeness = graph.get("completeness", {})
    if not isinstance(completeness, dict) or completeness.get("complete") is not True:
        return {
            "version": 1,
            "status": "incomplete_graph",
            "execution_performed": False,
            "reason": "A complete application graph is required before prioritizing tests.",
            "tasks": [],
            "summary": {"tasks": 0, "approval_required": 0, "read_only_candidates": 0},
            "module_priority_scores": {},
        }

    nodes = [item for item in graph.get("nodes", []) if isinstance(item, dict)]
    edges = [item for item in graph.get("edges", []) if isinstance(item, dict)]
    by_key = _node_index(nodes)
    outgoing = defaultdict(list)
    incoming = defaultdict(list)
    for edge in edges:
        source = str(edge.get("source_key") or "")
        target = str(edge.get("target_key") or "")
        if source in by_key and target in by_key:
            outgoing[source].append(edge)
            incoming[target].append(edge)

    previous_assets = baseline.get("asset_fingerprints", {})
    previous_assets = previous_assets if isinstance(previous_assets, dict) else {}
    prior_findings = baseline.get("finding_memories", [])
    prior_findings = [item for item in prior_findings if isinstance(item, dict)] if isinstance(prior_findings, list) else []
    adaptive_task_memories = baseline.get("adaptive_task_memories", {})
    adaptive_task_memories = adaptive_task_memories if isinstance(adaptive_task_memories, dict) else {}
    prior_by_locator = defaultdict(list)
    for finding in prior_findings:
        locator = str(finding.get("locator") or "")
        if locator:
            prior_by_locator[locator].append(finding)

    tasks_by_id = {}
    module_scores = defaultdict(int)

    def asset_behavior_fingerprint(asset_key: str) -> str:
        """Fingerprint only observations causally/structurally attached to this asset."""
        signals = set()
        for edge in outgoing.get(asset_key, []):
            target_key = str(edge.get("target_key") or "")
            target = by_key.get(target_key, {})
            if target.get("type") in {"response_variation", "dom_transition"}:
                signals.add(
                    f"{target_key}|{target.get('fingerprint') or ''}|{target.get('attributes') or {}}"
                )

        for edge in incoming.get(asset_key, []):
            source_key = str(edge.get("source_key") or "")
            source = by_key.get(source_key, {})
            if source.get("type") not in {"browser_flow_step", "page"}:
                continue
            signals.add(
                f"{source_key}|{source.get('fingerprint') or ''}|{edge.get('type') or ''}"
            )
            for related_edge in outgoing.get(source_key, []):
                related_key = str(related_edge.get("target_key") or "")
                related = by_key.get(related_key, {})
                if related.get("type") in {"response_variation", "dom_transition"}:
                    signals.add(
                        f"{related_key}|{related.get('fingerprint') or ''}|{related.get('attributes') or {}}"
                    )

        return _digest("|".join(sorted(signals)) if signals else "no_observed_behavior")

    def add_task(
        asset: dict,
        family: str,
        score: float,
        reasons: list[str],
        *,
        operation: dict | None = None,
        evidence: list[str] | None = None,
        approval_reasons: list[str] | None = None,
        passive_only: bool = False,
        candidate_modules: list[str] | None = None,
    ):
        asset_key = str(asset.get("key") or "")
        locator = str(asset.get("locator") or "")
        if not asset_key or not locator:
            return
        attrs = asset.get("attributes", {})
        attrs = attrs if isinstance(attrs, dict) else {}
        operation_attrs = operation.get("attributes", {}) if isinstance(operation, dict) else {}
        operation_attrs = operation_attrs if isinstance(operation_attrs, dict) else {}
        method = str(
            operation_attrs.get("method")
            or attrs.get("observed_method")
            or attrs.get("method")
            or ""
        ).upper()[:12]
        risk = str(attrs.get("route_risk") or "standard").casefold()
        categories = set(attrs.get("route_risk_categories", []) or [])
        approval = list(approval_reasons or [])
        if risk in {"critical", "high"} or attrs.get("operator_review_required"):
            approval.append("The endpoint is classified as high-risk or critical.")
        # Unknown method evidence on a generic surface task is a passive
        # inventory item, not a request for manual approval to run an undefined test.
        unknown_method_passive = not method and family == "endpoint_surface_review"
        if not method and not unknown_method_passive:
            approval.append("The HTTP method is unknown; read-only semantics cannot be verified.")
        elif method and method not in _READ_METHODS:
            operation_kind = str(operation_attrs.get("operation_kind") or "").casefold()
            explicitly_read_only = (
                operation_kind == "query"
                or attrs.get("read_only") is True
                or operation_attrs.get("active_test_policy") == "read_only_query_only"
            )
            if not explicitly_read_only:
                approval.append("The observed operation is not a confirmed read-only method.")
        if operation_attrs.get("operation_kind") in {"mutation", "subscription"}:
            approval.append("GraphQL mutation/subscription operations require operator review.")
        if passive_only or (unknown_method_passive and not approval):
            mode = "passive_review"
            if unknown_method_passive:
                reasons = list(reasons) + [
                    "The request method was not observed; this endpoint is retained for passive inventory only and will not receive an active probe."
                ]
        elif approval:
            mode = "requires_operator_approval"
        else:
            mode = "read_only_candidate"

        component = {
            "new_asset": 18 if asset_key not in previous_assets else 0,
            "changed_asset": (
                16 if asset_key in previous_assets
                and previous_assets.get(asset_key) != asset.get("fingerprint") else 0
            ),
            "critical_route": 38 if risk == "critical" else 0,
            "high_route": 24 if risk == "high" else 0,
            "workflow_link": 12 if family == "business_invariant_review" else 0,
            "security_boundary": 10 if family in {
                "authorization_boundary_review", "sensitive_data_boundary_review"
            } else 0,
            "input_surface": 8 if family == "api_input_contract_review" else 0,
            "prior_finding": 14 if "A prior finding is due for revalidation." in reasons else 0,
            "response_anomaly": 8 if family == "response_variation_review" else 0,
            "graphql_operation": 8 if family in {
                "graphql_query_review", "graphql_mutation_review"
            } else 0,
        }
        identity = f"{asset_key}|{family}|{str(operation.get('key') or '') if operation else ''}"
        task_id = _digest(identity)[:24]
        task_memory = adaptive_task_memories.get(task_id, {})
        task_memory = task_memory if isinstance(task_memory, dict) else {}
        prior_state = str(task_memory.get("result_state") or "")
        prior_due = bool(task_memory.get("due", True))
        same_target = bool(
            task_memory.get("target_fingerprint")
            and str(task_memory.get("target_fingerprint")) == str(asset.get("fingerprint") or "")
        )
        evidence_identity = "|".join(sorted(
            str(item)[:200] for item in (evidence or []) if item
        ))
        operation_identity = str(operation.get("key") or "") if operation else ""
        behavior_fingerprint = asset_behavior_fingerprint(asset_key)
        task_evidence_fingerprint = _digest(
            f"{asset.get('fingerprint') or ''}|{evidence_identity}|"
            f"{operation_identity}|{behavior_fingerprint}"
        )
        same_evidence = bool(
            task_memory.get("evidence_fingerprint")
            and str(task_memory.get("evidence_fingerprint")) == task_evidence_fingerprint
        )
        same_behavior = bool(
            task_memory.get("behavior_fingerprint")
            and str(task_memory.get("behavior_fingerprint")) == behavior_fingerprint
        )
        defer_known_clean = (
            mode == "read_only_candidate"
            and prior_state == "assessed_no_anomaly"
            and same_target
            and same_evidence
            and not prior_due
        )
        if defer_known_clean:
            mode = "deferred_known_clean"
            reasons = list(reasons) + [
                "The same asset fingerprint was recently assessed without a reproducible behavioral anomaly; revalidation is deferred until its review window expires."
            ]
        elif prior_state == "behavioral_anomaly" and same_target:
            reasons = list(reasons) + [
                "A prior reproducible behavioral anomaly exists for this unchanged asset and is prioritized for revalidation."
            ]
            component["prior_behavioral_anomaly"] = 22
        score = _clamp_score(float(score) + sum(component.values()))
        task = {
            "id": task_id,
            "family": family,
            "target_asset_key": asset_key,
            "target_fingerprint": str(asset.get("fingerprint") or "")[:64],
            "evidence_fingerprint": task_evidence_fingerprint,
            "behavior_fingerprint": behavior_fingerprint,
            "target_type": str(asset.get("type") or "")[:48],
            "target_locator": locator[:2048],
            "target_label": str(asset.get("label") or asset.get("type") or "Asset")[:120],
            "method": method or None,
            "operation": (
                {
                    "key": str(operation.get("key") or ""),
                    "name": str(operation.get("label") or "")[:120],
                    "kind": str(operation_attrs.get("operation_kind") or "")[:24],
                }
                if operation else None
            ),
            "priority_score": score,
            "priority_band": "critical" if score >= 80 else "high" if score >= 60 else "normal" if score >= 35 else "low",
            "decision": mode,
            "approval_required": mode == "requires_operator_approval",
            "execution_performed": False,
            "memory": {
                "previous_state": prior_state[:32],
                "same_target_fingerprint": same_target,
                "same_evidence_fingerprint": same_evidence,
                "same_behavior_fingerprint": same_behavior,
                "behavior_fingerprint": behavior_fingerprint,
                "due": prior_due,
                "observation_count": max(0, min(1000000, int(task_memory.get("observation_count", 0) or 0))),
                "last_tested_at": str(task_memory.get("last_tested_at") or "")[:40] or None,
                "input_fingerprint": str(task_memory.get("input_fingerprint") or "")[:64],
                "tested_point_fingerprints": [
                    str(value)[:64]
                    for value in (task_memory.get("tested_point_fingerprints", []) or [])[:500]
                    if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                ],
            },
            "deferred_reason": "recent_clean_assessment_same_fingerprint" if defer_known_clean else None,
            "reasons": list(dict.fromkeys(str(item)[:180] for item in reasons if item))[:_MAX_REASONS],
            "approval_reasons": list(dict.fromkeys(approval))[:5],
            "evidence_relations": list(dict.fromkeys(str(item)[:64] for item in (evidence or []) if item))[:12],
            "score_components": component,
            "candidate_modules": sorted({
                str(name).strip()[:96]
                for name in (
                    candidate_modules
                    if candidate_modules is not None
                    else _FAMILY_MODULES.get(family, ())
                )
                if isinstance(name, str)
                and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", str(name).strip())
            })[:12],
        }
        existing = tasks_by_id.get(task_id)
        if existing is None:
            tasks_by_id[task_id] = task
        else:
            existing["candidate_modules"] = sorted(set(
                existing.get("candidate_modules", []) + task["candidate_modules"]
            ))[:12]
            existing["reasons"] = list(dict.fromkeys(
                existing.get("reasons", []) + task["reasons"]
            ))[:_MAX_REASONS]
            existing["evidence_relations"] = list(dict.fromkeys(
                existing.get("evidence_relations", []) + task["evidence_relations"]
            ))[:12]
            if task["priority_score"] > existing["priority_score"]:
                task["candidate_modules"] = existing["candidate_modules"]
                tasks_by_id[task_id] = task

    endpoints = []
    for node in nodes:
        if node.get("type") not in _ENDPOINT_TYPES or not node.get("locator"):
            continue
        attrs = node.get("attributes", {})
        attrs = attrs if isinstance(attrs, dict) else {}
        if attrs.get("in_scope", True) is False:
            continue
        endpoints.append(node)
    for endpoint in endpoints:
        key = str(endpoint.get("key") or "")
        attrs = endpoint.get("attributes", {})
        attrs = attrs if isinstance(attrs, dict) else {}
        risk = str(attrs.get("route_risk") or "standard").casefold()
        categories = set(attrs.get("route_risk_categories", []) or [])
        method = str(attrs.get("observed_method") or attrs.get("method") or "GET").upper()
        reasons = ["Endpoint was discovered inside the authorized application graph."]
        if key not in previous_assets:
            reasons.append("The endpoint is new to the saved site baseline.")
        elif previous_assets.get(key) != endpoint.get("fingerprint"):
            reasons.append("The endpoint's structural fingerprint changed.")
        if risk in {"critical", "high"}:
            reasons.append(f"Route risk classification: {risk}.")
        relation_types = {str(edge.get("type") or "") for edge in outgoing[key] + incoming[key]}
        related_fields = set()
        related_invariants = set()
        workflow_linked = False
        response_anomaly = False

        # Follow only meaningful local relationships. Avoid traversing site/host
        # containment edges, which would incorrectly associate every asset together.
        for edge in outgoing[key]:
            relation = str(edge.get("type") or "")
            child_key = str(edge.get("target_key") or "")
            child = by_key.get(child_key, {})
            if relation in {"accepts_input", "receives_browser_form"} and child:
                for field_edge in outgoing[child_key]:
                    if field_edge.get("type") == "contains_input":
                        field_key = str(field_edge.get("target_key") or "")
                        if field_key in by_key:
                            related_fields.add(field_key)
            if relation == "has_response_variation":
                response_anomaly = True
        for edge in incoming[key]:
            relation = str(edge.get("type") or "")
            parent_key = str(edge.get("source_key") or "")
            parent = by_key.get(parent_key, {})
            if relation == "targets_endpoint" and parent.get("type") == "workflow_step":
                workflow_linked = True
                for workflow_edge in incoming[parent_key]:
                    if workflow_edge.get("type") == "contains_step":
                        workflow_key = str(workflow_edge.get("source_key") or "")
                        workflow_node = by_key.get(workflow_key, {})
                        if workflow_node.get("type") == "workflow":
                            workflow_linked = True
                            for invariant_edge in outgoing[workflow_key]:
                                if invariant_edge.get("type") == "encodes_invariant":
                                    invariant_key = str(invariant_edge.get("target_key") or "")
                                    invariant_node = by_key.get(invariant_key, {})
                                    invariant_attrs = invariant_node.get("attributes", {})
                                    invariant_attrs = invariant_attrs if isinstance(invariant_attrs, dict) else {}
                                    invariant_code = str(invariant_attrs.get("invariant_code") or "")
                                    if invariant_code:
                                        related_invariants.add(invariant_code.casefold())
            if relation == "loads_endpoint" and parent.get("type") == "page":
                pass
        # A field can also connect to an invariant discovered from a workflow case.
        for field_key in list(related_fields):
            for invariant_edge in outgoing[field_key]:
                if invariant_edge.get("type") != "associated_with_invariant":
                    continue
                invariant_node = by_key.get(str(invariant_edge.get("target_key") or ""), {})
                invariant_attrs = invariant_node.get("attributes", {})
                invariant_attrs = invariant_attrs if isinstance(invariant_attrs, dict) else {}
                invariant_code = str(invariant_attrs.get("invariant_code") or "")
                if invariant_code:
                    related_invariants.add(invariant_code.casefold())
        if any(edge.get("type") == "has_response_variation" for edge in outgoing[key]):
            response_anomaly = True

        local_prior = prior_by_locator.get(str(endpoint.get("locator") or ""), [])
        due_prior = [
            item for item in local_prior
            if str(item.get("result_state") or "") in {"confirmed", "candidate"}
            and item.get("due", True)
        ]
        endpoint_evidence = list(relation_types)
        # The task evidence fingerprint must change when linked form fields,
        # workflow steps, invariants, or observed response variations change,
        # even when the endpoint URL and its own node fingerprint stay stable.
        for edge in outgoing[key] + incoming[key]:
            relation = str(edge.get("type") or "")
            if relation not in {
                "accepts_input", "receives_browser_form", "has_response_variation",
                "targets_endpoint", "loads_endpoint",
            }:
                continue
            neighbour = (
                str(edge.get("target_key") or "")
                if str(edge.get("source_key") or "") == key
                else str(edge.get("source_key") or "")
            )
            if neighbour:
                endpoint_evidence.append(f"{relation}:{neighbour}")
        endpoint_evidence.extend(f"input:{field_key}" for field_key in sorted(related_fields))
        endpoint_evidence.extend(f"invariant:{code}" for code in sorted(related_invariants))

        families = set()
        if categories.intersection({"identity_and_access"}):
            families.add("authorization_boundary_review")
        if categories.intersection({"sensitive_data"}):
            families.add("sensitive_data_boundary_review")
        if categories.intersection({"financial_and_payment", "state_changing_action"}):
            families.add("business_invariant_review")
        if related_fields:
            families.add("api_input_contract_review")
        if related_invariants:
            families.update(
                _INVARIANT_FAMILY[name]
                for name in related_invariants
                if name in _INVARIANT_FAMILY
            )
        if workflow_linked and not related_invariants:
            families.add("business_invariant_review")
        if response_anomaly:
            families.add("response_variation_review")
        if not families:
            families.add("endpoint_surface_review")

        for family in sorted(families):
            family_reasons = list(reasons)
            if related_fields and family == "api_input_contract_review":
                family_reasons.append(f"{len(related_fields)} structurally discovered input field(s) are linked to this endpoint.")
            if related_invariants and family == "business_invariant_review":
                family_reasons.append("The endpoint is connected to one or more declared business invariants.")
            if workflow_linked and family == "business_invariant_review":
                family_reasons.append("The endpoint participates in a discovered multi-step workflow.")
            if response_anomaly and family == "response_variation_review":
                family_reasons.append("Passive observations recorded response variation for this endpoint.")
            if due_prior:
                family_reasons.append("A prior finding is due for revalidation.")
            approvals = []
            if family == "business_invariant_review" and (method not in _READ_METHODS or risk in {"critical", "high"}):
                approvals.append("Business-logic validation may affect application state.")
            if method not in _READ_METHODS and attrs.get("read_only") is not True:
                approvals.append("No explicit read-only contract was established for this operation.")
            passive = endpoint.get("type") in {"websocket_endpoint", "event_stream"}
            add_task(
                endpoint,
                family,
                20,
                family_reasons,
                evidence=endpoint_evidence,
                approval_reasons=approvals,
                passive_only=passive,
            )
        for finding in due_prior:
            family = "finding_revalidation_review"
            source_modules = finding.get("source_modules", [])
            if not isinstance(source_modules, list):
                source_modules = []
            if finding.get("module_name"):
                source_modules = list(source_modules) + [finding.get("module_name")]
            prior_modules = sorted({
                str(name).strip()[:96]
                for name in source_modules
                if isinstance(name, str)
                and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", name.strip())
            })[:12]
            add_task(
                endpoint,
                family,
                50,
                reasons + ["A prior finding is due for revalidation."],
                evidence=["historical_finding_memory"],
                approval_reasons=(
                    ["The historical finding is associated with a high-risk route."]
                    if risk in {"critical", "high"} else []
                ),
                candidate_modules=prior_modules,
            )

    # GraphQL root operations are first-class test candidates and inherit the
    # endpoint's scope/risk policy. Query is not confused with mutation.
    for edge in edges:
        if edge.get("type") != "exposes_operation":
            continue
        endpoint = by_key.get(str(edge.get("source_key") or ""))
        operation = by_key.get(str(edge.get("target_key") or ""))
        if not endpoint or endpoint.get("type") not in _ENDPOINT_TYPES or not operation:
            continue
        op_attrs = operation.get("attributes", {})
        op_attrs = op_attrs if isinstance(op_attrs, dict) else {}
        kind = str(op_attrs.get("operation_kind") or "").casefold()
        family = "graphql_query_review" if kind == "query" else "graphql_mutation_review"
        reasons = [
            f"GraphQL {kind or 'operation'} field was discovered from schema metadata.",
            "Only the operation name and structural relationship are retained; no query variables or values are stored.",
        ]
        approvals = []
        if kind != "query" or op_attrs.get("operator_review_required"):
            approvals.append("Only read-only GraphQL Query operations are eligible for safe review.")
        if endpoint.get("attributes", {}).get("route_risk") in {"critical", "high"}:
            approvals.append("The GraphQL endpoint is classified as high-risk or critical.")
        add_task(
            endpoint,
            family,
            35,
            reasons,
            operation=operation,
            evidence=["exposes_operation", "declares_operation"],
            approval_reasons=approvals,
        )

    tasks = sorted(
        tasks_by_id.values(),
        key=lambda item: (-item["priority_score"], item["target_locator"], item["family"], item["id"]),
    )[:_MAX_TASKS]
    for task in tasks:
        # Only tasks already classified as read-only candidates may influence
        # active-module ordering. Approval-required and passive-review tasks stay
        # visible in the plan but cannot pull an active module forward.
        if task["decision"] != "read_only_candidate":
            continue
        for module_name in task["candidate_modules"]:
            module_scores[module_name] = max(module_scores[module_name], task["priority_score"])

    approval_count = sum(1 for task in tasks if task["approval_required"])
    read_only_count = sum(1 for task in tasks if task["decision"] == "read_only_candidate")
    passive_count = sum(1 for task in tasks if task["decision"] == "passive_review")
    deferred_count = sum(1 for task in tasks if task["decision"] == "deferred_known_clean")
    return {
        "version": 1,
        "status": "ready",
        "strategy": "evidence_weighted_non_executing",
        "execution_performed": False,
        "scope": {
            "scope_fingerprint": str(graph.get("scope_fingerprint") or "")[:64],
            "authorized_graph_only": True,
            "out_of_scope_assets_included": False,
        },
        "summary": {
            "endpoints_considered": len(endpoints),
            "tasks": len(tasks),
            "approval_required": approval_count,
            "read_only_candidates": read_only_count,
            "passive_reviews": passive_count,
            "deferred_known_clean": deferred_count,
            "critical_or_high_priority": sum(1 for task in tasks if task["priority_score"] >= 60),
            "omitted_by_limit": max(0, len(tasks_by_id) - _MAX_TASKS),
        },
        "module_priority_scores": dict(sorted(module_scores.items())),
        "tasks": tasks,
        "policy": {
            "network_requests_sent": 0,
            "payloads_generated": False,
            "workflow_replay_performed": False,
            "state_changes_attempted": False,
            "approval_required_for_sensitive_operations": True,
        },
    }
