"""Regression tests for the non-executing evidence-driven assessment planner."""

from scanner.adaptive_test_planner import build_adaptive_test_plan


def _graph(nodes, edges, *, complete=True):
    return {
        "version": 4,
        "fingerprint": "stable-surface-fingerprint",
        "scope_fingerprint": "authorized-scope",
        "nodes": nodes,
        "edges": edges,
        "completeness": {
            "complete": complete,
            "omitted": {"nodes_omitted": 0, "edges_omitted": 0},
        },
    }


def _node(key, kind, locator, label=None, **attributes):
    return {
        "key": key,
        "type": kind,
        "locator": locator,
        "label": label or kind,
        "fingerprint": "fp-" + key,
        "attributes": attributes,
    }


def _edge(source, target, kind):
    return {
        "key": f"{source}:{kind}:{target}",
        "source_key": source,
        "target_key": target,
        "type": kind,
        "attributes": {},
    }


def test_critical_endpoint_and_business_invariant_tasks_require_approval():
    endpoint = _node(
        "endpoint-1",
        "api_endpoint",
        "https://app.example.test/api/payments/transfer",
        "POST /api/payments/transfer",
        method="POST",
        route_risk="critical",
        route_risk_categories=["financial_and_payment", "identity_and_access"],
        operator_review_required=True,
        in_scope=True,
    )
    form = _node("form-1", "form", "form:payments", "POST payment form")
    amount = _node("field-amount", "input_field", "field:amount", "total_amount")
    owner = _node("field-owner", "input_field", "field:owner", "owner_id")
    invariant = _node(
        "invariant-1",
        "business_invariant",
        "invariant:ownership",
        "object ownership and authorization",
        invariant_code="object_ownership_and_authorization",
    )
    workflow = _node("workflow-1", "workflow", "workflow:payment", "Payment workflow")
    step = _node("step-1", "workflow_step", "step:transfer", "POST transfer")
    graph = _graph(
        [endpoint, form, amount, owner, invariant, workflow, step],
        [
            _edge("endpoint-1", "form-1", "accepts_input"),
            _edge("form-1", "field-amount", "contains_input"),
            _edge("form-1", "field-owner", "contains_input"),
            _edge("field-owner", "invariant-1", "associated_with_invariant"),
            _edge("workflow-1", "step-1", "contains_step"),
            _edge("workflow-1", "invariant-1", "encodes_invariant"),
            _edge("step-1", "endpoint-1", "targets_endpoint"),
        ],
    )

    plan = build_adaptive_test_plan(graph)

    families = {task["family"] for task in plan["tasks"]}
    assert "authorization_boundary_review" in families
    assert "business_invariant_review" in families
    assert "api_input_contract_review" in families
    relevant = [
        task for task in plan["tasks"]
        if task["target_asset_key"] == "endpoint-1"
    ]
    assert relevant
    assert all(task["approval_required"] for task in relevant)
    assert all(task["decision"] == "requires_operator_approval" for task in relevant)
    assert plan["policy"]["network_requests_sent"] == 0
    assert plan["policy"]["state_changes_attempted"] is False
    assert plan["execution_performed"] is False


def test_graphql_query_is_read_only_candidate_but_mutation_requires_approval():
    endpoint = _node(
        "graphql-endpoint",
        "api_endpoint",
        "https://app.example.test/graphql",
        "GraphQL",
        method="POST",
        route_risk="standard",
        route_risk_categories=[],
        operator_review_required=False,
        in_scope=True,
    )
    query = _node(
        "graphql-query",
        "api_operation",
        "graphql:query:listOrders",
        "listOrders",
        protocol="graphql",
        operation_kind="query",
        operator_review_required=False,
        active_test_policy="read_only_query_only",
    )
    mutation = _node(
        "graphql-mutation",
        "api_operation",
        "graphql:mutation:updateOrder",
        "updateOrder",
        protocol="graphql",
        operation_kind="mutation",
        operator_review_required=True,
        active_test_policy="manual_approval_and_non_destructive_profile",
    )
    graph = _graph(
        [endpoint, query, mutation],
        [
            _edge("graphql-endpoint", "graphql-query", "exposes_operation"),
            _edge("graphql-endpoint", "graphql-mutation", "exposes_operation"),
        ],
    )

    plan = build_adaptive_test_plan(graph)
    operations = {
        task["operation"]["name"]: task
        for task in plan["tasks"] if task["operation"]
    }

    assert operations["listOrders"]["decision"] == "read_only_candidate"
    assert operations["listOrders"]["approval_required"] is False
    assert operations["updateOrder"]["decision"] == "requires_operator_approval"
    assert operations["updateOrder"]["approval_required"] is True


def test_due_prior_finding_increases_priority_without_claiming_revalidation():
    endpoint = _node(
        "endpoint-1",
        "route",
        "https://app.example.test/accounts/{id}",
        "Accounts",
        method="GET",
        route_risk="standard",
        route_risk_categories=[],
        in_scope=True,
    )
    graph = _graph([endpoint], [])
    baseline = {
        "asset_fingerprints": {"endpoint-1": "fp-endpoint-1"},
        "finding_memories": [{
            "asset_key": "old-finding",
            "result_state": "candidate",
            "locator": "https://app.example.test/accounts/{id}",
            "cwe": "CWE-639",
            "severity": "High",
            "due": True,
        }],
    }

    plan = build_adaptive_test_plan(graph, baseline)
    task = next(item for item in plan["tasks"] if item["family"] == "finding_revalidation_review")

    assert task["priority_score"] >= 60
    assert task["execution_performed"] is False
    assert task["decision"] == "read_only_candidate"
    assert "A prior finding is due for revalidation." in task["reasons"]


def test_out_of_scope_assets_and_incomplete_graph_are_never_planned():
    out_of_scope = _node(
        "external-endpoint",
        "api_endpoint",
        "https://outside.example.net/admin",
        "External",
        in_scope=False,
        route_risk="critical",
        route_risk_categories=["identity_and_access"],
    )
    graph = _graph([out_of_scope], [])
    plan = build_adaptive_test_plan(graph)
    assert plan["summary"]["endpoints_considered"] == 0
    assert plan["tasks"] == []

    incomplete = build_adaptive_test_plan(_graph([out_of_scope], [], complete=False))
    assert incomplete["status"] == "incomplete_graph"
    assert incomplete["tasks"] == []
    assert incomplete["execution_performed"] is False


def test_plan_is_deterministic_and_module_priorities_only_reference_known_candidates():
    endpoints = [
        _node(
            "endpoint-critical",
            "api_endpoint",
            "https://app.example.test/admin/users",
            "Admin users",
            method="GET",
            route_risk="critical",
            route_risk_categories=["identity_and_access"],
            operator_review_required=True,
            in_scope=True,
        ),
        _node(
            "endpoint-standard",
            "api_endpoint",
            "https://app.example.test/catalog",
            "Catalog",
            method="GET",
            route_risk="standard",
            route_risk_categories=[],
            in_scope=True,
        ),
    ]
    graph = _graph(endpoints, [])
    first = build_adaptive_test_plan(graph)
    second = build_adaptive_test_plan(graph)

    assert [task["id"] for task in first["tasks"]] == [task["id"] for task in second["tasks"]]
    assert first["module_priority_scores"] == second["module_priority_scores"]
    assert "AdaptiveBehaviorModule" in first["module_priority_scores"]
    assert "AccessControlModule" not in first["module_priority_scores"]
    assert first["tasks"][0]["priority_score"] >= first["tasks"][-1]["priority_score"]
    assert all(task["execution_performed"] is False for task in first["tasks"])


def test_unknown_http_method_generic_surface_review_stays_passive_without_prompting_operator():
    endpoint = _node(
        "unknown-method-endpoint",
        "api_endpoint",
        "https://app.example.test/api/unknown",
        "Unknown method endpoint",
        route_risk="standard",
        route_risk_categories=[],
        in_scope=True,
    )
    plan = build_adaptive_test_plan(_graph([endpoint], []))
    task = plan["tasks"][0]

    assert task["method"] is None
    assert task["decision"] == "passive_review"
    assert task["approval_required"] is False
    assert any("passive inventory only" in item for item in task["reasons"])
    assert not task["approval_reasons"]


def test_approval_required_tasks_do_not_prioritize_active_modules():
    endpoint = _node(
        "critical-admin",
        "api_endpoint",
        "https://app.example.test/admin/users",
        "Admin users",
        method="GET",
        route_risk="critical",
        route_risk_categories=["identity_and_access"],
        operator_review_required=True,
        in_scope=True,
    )
    plan = build_adaptive_test_plan(_graph([endpoint], []))
    assert plan["summary"]["approval_required"] > 0
    assert plan["module_priority_scores"] == {}

def test_unchanged_recently_clean_task_is_deferred_until_review_window():
    endpoint = _node(
        "endpoint-clean", "api_endpoint", "https://app.example.test/catalog", "Catalog",
        method="GET", route_risk="standard", route_risk_categories=[], in_scope=True,
    )
    graph = _graph([endpoint], [])
    initial_task = build_adaptive_test_plan(graph)["tasks"][0]
    task_id = initial_task["id"]
    baseline = {
        "asset_fingerprints": {"endpoint-clean": "fp-endpoint-clean"},
        "adaptive_task_memories": {task_id: {
            "result_state": "assessed_no_anomaly",
            "target_fingerprint": "fp-endpoint-clean",
            "evidence_fingerprint": initial_task["evidence_fingerprint"],
            "observation_count": 2,
            "due": False,
            "last_tested_at": "2026-12-09T08:00:00+00:00",
        }},
    }
    plan = build_adaptive_test_plan(graph, baseline)
    task = next(item for item in plan["tasks"] if item["id"] == task_id)
    assert task["decision"] == "deferred_known_clean"
    assert task["deferred_reason"] == "recent_clean_assessment_same_fingerprint"
    assert task["memory"]["previous_state"] == "assessed_no_anomaly"
    assert task["memory"]["same_evidence_fingerprint"] is True
    assert task["memory"]["observation_count"] == 2
    assert plan["summary"]["deferred_known_clean"] == 1
    assert "AdaptiveBehaviorModule" not in plan["module_priority_scores"]


def test_changed_asset_or_due_clean_memory_is_requeued():
    import hashlib

    endpoint = _node(
        "endpoint-clean", "api_endpoint", "https://app.example.test/catalog", "Catalog",
        method="GET", route_risk="standard", route_risk_categories=[], in_scope=True,
    )
    task_id = hashlib.sha256(b"endpoint-clean|endpoint_surface_review|").hexdigest()[:24]
    memories = (
        {"result_state": "assessed_no_anomaly", "target_fingerprint": "old-fingerprint", "due": False},
        {"result_state": "assessed_no_anomaly", "target_fingerprint": "fp-endpoint-clean", "due": True},
    )
    for memory in memories:
        plan = build_adaptive_test_plan(_graph([endpoint], []), {
            "asset_fingerprints": {"endpoint-clean": "fp-endpoint-clean"},
            "adaptive_task_memories": {task_id: memory},
        })
        task = next(item for item in plan["tasks"] if item["id"] == task_id)
        assert task["decision"] == "read_only_candidate"

def test_new_input_field_evidence_requeues_same_unchanged_endpoint_task():
    endpoint = _node(
        "endpoint-inputs", "api_endpoint", "https://app.example.test/catalog",
        "Catalog", method="GET", route_risk="standard",
        route_risk_categories=[], in_scope=True,
    )
    form = _node("form-inputs", "form", "form:catalog", "Catalog search form")
    first_field = _node("field-query", "input_field", "field:q", "q")
    second_field = _node("field-filter", "input_field", "field:filter", "filter")
    first_graph = _graph(
        [endpoint, form, first_field],
        [
            _edge("endpoint-inputs", "form-inputs", "accepts_input"),
            _edge("form-inputs", "field-query", "contains_input"),
        ],
    )
    changed_graph = _graph(
        [endpoint, form, first_field, second_field],
        [
            _edge("endpoint-inputs", "form-inputs", "accepts_input"),
            _edge("form-inputs", "field-query", "contains_input"),
            _edge("form-inputs", "field-filter", "contains_input"),
        ],
    )
    first_plan = build_adaptive_test_plan(first_graph)
    first_task = next(item for item in first_plan["tasks"] if item["family"] == "api_input_contract_review")
    baseline = {
        "asset_fingerprints": {"endpoint-inputs": "fp-endpoint-inputs"},
        "adaptive_task_memories": {
            first_task["id"]: {
                "result_state": "assessed_no_anomaly",
                "target_fingerprint": "fp-endpoint-inputs",
                "evidence_fingerprint": first_task["evidence_fingerprint"],
                "due": False,
                "observation_count": 1,
            }
        },
    }

    changed_plan = build_adaptive_test_plan(changed_graph, baseline)
    changed_task = next(
        item for item in changed_plan["tasks"]
        if item["family"] == "api_input_contract_review"
    )

    assert changed_task["id"] == first_task["id"]
    assert changed_task["memory"]["same_target_fingerprint"] is True
    assert changed_task["memory"]["same_evidence_fingerprint"] is False
    assert changed_task["decision"] == "read_only_candidate"




def test_high_risk_endpoint_still_requires_operator_review_when_method_is_unknown():
    endpoint = _node(
        "unknown-critical-endpoint", "api_endpoint",
        "https://app.example.test/api/admin/transfer", "Unknown critical endpoint",
        route_risk="critical", route_risk_categories=["financial_and_payment"],
        operator_review_required=True, in_scope=True,
    )
    plan = build_adaptive_test_plan(_graph([endpoint], []))
    task = next(item for item in plan["tasks"] if item["approval_required"])
    assert task["decision"] == "requires_operator_approval"
    assert task["approval_required"] is True
    assert any("high-risk or critical" in item for item in task["approval_reasons"])


def test_due_prior_finding_retains_its_source_engines_for_targeted_revalidation():
    endpoint = _node(
        "prior-finding-route",
        "api_endpoint",
        "https://app.example.test/accounts/{id}",
        "Account endpoint",
        method="GET",
        route_risk="standard",
        route_risk_categories=[],
        in_scope=True,
    )
    baseline = {
        "finding_memories": [
            {
                "locator": "https://app.example.test/accounts/{id}",
                "result_state": "confirmed",
                "due": True,
                "source_modules": ["AccessControlModule", "SQLInjectionModuleV5"],
            },
            {
                "locator": "https://app.example.test/accounts/{id}",
                "result_state": "candidate",
                "due": True,
                "source_modules": ["GraphQLSecurityModule"],
            },
        ],
    }

    plan = build_adaptive_test_plan(_graph([endpoint], []), baseline)
    review_task = next(
        item for item in plan["tasks"]
        if item["family"] == "finding_revalidation_review"
    )

    assert review_task["candidate_modules"] == [
        "AccessControlModule",
        "GraphQLSecurityModule",
        "SQLInjectionModuleV5",
    ]
    assert review_task["execution_performed"] is False
    assert set(plan["module_priority_scores"]) == {
        "AccessControlModule",
        "AdaptiveBehaviorModule",
        "GraphQLSecurityModule",
        "SQLInjectionModuleV5",
    }
    assert all(score > 0 for score in plan["module_priority_scores"].values())
