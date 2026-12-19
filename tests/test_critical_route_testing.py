"""Validation tests for opt-in critical-route active testing."""

import pytest

from scanner.critical_route_testing import (
    CriticalRouteTestError,
    build_critical_route_batch_plan,
    validate_critical_route_test_target,
)
from scanner.site_intelligence import build_application_graph


def graph_fixture():
    return {
        "completeness": {"complete": True, "limits": {}, "omitted": {}},
        "nodes": [
            {"type": "host", "locator": "app.example.test"},
            {
                "type": "api_endpoint",
                "key": "critical-route-key",
                "locator": "https://app.example.test/admin/users",
                "attributes": {
                    "route_risk": "critical",
                    "route_risk_categories": ["identity_and_access", "sensitive_data"],
                    "route_risk_signals": ["admin", "users"],
                    "active_test_policy": "manual_approval_and_non_destructive_profile",
                    "query_parameter_names": ["search", "page"],
                },
            },
        ],
    }


def test_critical_route_active_test_requires_exact_inventoried_target():
    selected = validate_critical_route_test_target(
        graph_fixture(),
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users?search=ESSCAN_TEST",
    )
    assert selected["route_risk"] == "critical"
    assert selected["path"] == "/admin/users"
    assert selected["query_parameter_names"] == ["search"]


@pytest.mark.parametrize("candidate", [
    "https://outside.example.test/admin/users",
    "https://app.example.test/admin/roles",
    "https://app.example.test/admin/users/123",
    "http://app.example.test/admin/users",
    "https://app.example.test:9443/admin/users",
    "https://app.example.test/admin/users?token=private",
    "https://app.example.test/admin/users?search=x&other=y",
])
def test_critical_route_validation_rejects_out_of_inventory_targets(candidate):
    with pytest.raises(CriticalRouteTestError):
        validate_critical_route_test_target(
            graph_fixture(),
            "https://app.example.test/",
            "critical-route-key",
            candidate,
        )


def test_critical_route_rejects_real_query_values_and_accepts_only_synthetic_values():
    graph = graph_fixture()
    with pytest.raises(CriticalRouteTestError, match="synthetic value"):
        validate_critical_route_test_target(
            graph,
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test/admin/users?search=alice",
        )


def test_critical_route_request_path_retains_exact_concrete_id_for_network_scope():
    graph = graph_fixture()
    graph["nodes"][1]["locator"] = "https://app.example.test/admin/users/{id}"
    selected = validate_critical_route_test_target(
        graph,
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users/12345678?search=ESSCAN_TEST",
    )
    assert selected["path"] == "/admin/users/{id}"
    assert selected["request_path"] == "/admin/users/12345678"


def test_critical_route_exports_only_synthetic_observed_form_fields():
    graph = graph_fixture()
    form_locator = "https://app.example.test/admin/users|POST|formhash"
    graph["nodes"].append({
        "type": "form",
        "key": "admin-users-form",
        "locator": form_locator,
        "attributes": {
            "method": "POST",
            "field_count": 3,
            "fields": [
                {"name": "search", "type": "string", "location": "body"},
                {"name": "page", "type": "integer", "location": "body"},
                {"name": "session_token", "type": "string", "location": "body"},
            ],
            "content_type": "json",
            "body_content_type": "application/json",
            "operation_type": "query",
            "read_only": True,
            "operation_id": "searchUsers",
        },
    })
    selected = validate_critical_route_test_target(
        graph,
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users?search=ESSCAN_TEST",
    )
    assert len(selected["observed_forms"]) == 1
    form = selected["observed_forms"][0]
    assert form["method"] == "post"
    assert form["read_only"] is True
    assert form["source"] == "critical_route_inventory"
    assert form["inputs"] == [
        {"name": "search", "type": "string", "in": "body", "value": "ESSCAN_TEST"},
        {"name": "page", "type": "integer", "in": "body", "value": 1},
    ]
    assert form["body_template"] == {"search": "ESSCAN_TEST", "page": 1}
    assert "session_token" not in repr(form)
    assert "alice" not in repr(form)


def test_critical_route_rejects_duplicate_query_keys():
    with pytest.raises(CriticalRouteTestError, match="Duplicate"):
        validate_critical_route_test_target(
            graph_fixture(),
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test/admin/users?search=ESSCAN_TEST&search=ESSCAN_TEST",
        )


def test_critical_route_filters_sensitive_or_malformed_form_fields():
    graph = graph_fixture()
    graph["nodes"].append({
        "type": "form",
        "key": "unsafe-form",
        "locator": "https://app.example.test/admin/users|POST|unsafe",
        "attributes": {
            "method": "POST",
            "content_type": "json",
            "read_only": True,
            "fields": [
                {"name": "search", "type": "string", "location": "body"},
                {"name": "session_token", "type": "string", "location": "body"},
                {"name": "profile.secret", "type": "string", "location": "body"},
            ],
        },
    })
    selected = validate_critical_route_test_target(
        graph,
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users?search=ESSCAN_TEST",
    )
    form = selected["observed_forms"][0]
    assert [item["name"] for item in form["inputs"]] == ["search"]
    assert "session_token" not in repr(form)
    assert "profile.secret" not in repr(form)


def test_critical_route_drops_json_fields_with_sensitive_nested_paths():
    graph = graph_fixture()
    graph["nodes"].append({
        "type": "form",
        "key": "nested-json-form",
        "locator": "https://app.example.test/admin/users|POST|nested",
        "attributes": {
            "method": "POST",
            "content_type": "json",
            "read_only": True,
            "fields": [
                {"name": "safeName", "type": "string", "location": "body", "json_path": ["profile", "displayName"]},
                {"name": "secretValue", "type": "string", "location": "body", "json_path": ["profile", "secret"]},
            ],
        },
    })
    selected = validate_critical_route_test_target(
        graph,
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users?search=ESSCAN_TEST",
    )
    form = selected["observed_forms"][0]
    assert [item["name"] for item in form["inputs"]] == ["safeName"]
    assert form["body_template"] == {"profile": {"displayName": "ESSCAN_TEST"}}
    assert "secret" not in repr(form)


def test_state_changing_routes_cannot_be_active_tested():
    graph = graph_fixture()
    graph["nodes"][1]["attributes"]["route_risk_categories"].append("state_changing_action")
    with pytest.raises(CriticalRouteTestError, match="state-changing action"):
        validate_critical_route_test_target(
            graph,
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test/admin/users",
        )


def test_incomplete_graph_cannot_authorize_an_active_route_test():
    graph = graph_fixture()
    graph["completeness"]["complete"] = False
    with pytest.raises(CriticalRouteTestError, match="complete"):
        validate_critical_route_test_target(
            graph,
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test/admin/users",
        )



@pytest.mark.parametrize("encoded_path", [
    "/admin%252fdelete/users",
    "/%252e%252e/admin/users",
])
def test_critical_route_rejects_nested_percent_encoded_path_semantics(encoded_path):
    graph = graph_fixture()
    graph["nodes"][1]["locator"] = "https://app.example.test" + encoded_path
    with pytest.raises(CriticalRouteTestError, match="Nested percent-encoded"):
        validate_critical_route_test_target(
            graph,
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test" + encoded_path,
        )


@pytest.mark.parametrize("array_index", [-1, 33, 10**9])
def test_critical_route_drops_json_fields_with_unsafe_array_indexes(array_index):
    graph = graph_fixture()
    graph["nodes"].append({
        "type": "form",
        "key": "oversized-array-index-form",
        "locator": "https://app.example.test/admin/users|POST|array-index",
        "attributes": {
            "method": "POST",
            "content_type": "json",
            "read_only": True,
            "fields": [
                {
                    "name": "displayName",
                    "type": "string",
                    "location": "body",
                    "json_path": ["items", array_index, "name"],
                },
            ],
        },
    })
    selected = validate_critical_route_test_target(
        graph,
        "https://app.example.test/",
        "critical-route-key",
        "https://app.example.test/admin/users?search=ESSCAN_TEST",
    )
    assert selected["observed_forms"] == []


def test_critical_route_rejects_malformed_url_without_leaking_parser_exception():
    with pytest.raises(CriticalRouteTestError, match="malformed"):
        validate_critical_route_test_target(
            graph_fixture(),
            "https://app.example.test/",
            "critical-route-key",
            "https://[invalid]/admin/users",
        )


def test_critical_route_port_allowlist_comes_only_from_selected_endpoint():
    from scanner.critical_route_testing import _candidate_ports

    graph = graph_fixture()
    graph["nodes"].append(
        {"type": "api_endpoint", "locator": "https://other.example.test:9443/private"}
    )
    selected = graph["nodes"][1]
    assert _candidate_ports(graph, selected) == {80, 443}

    selected["locator"] = "https://app.example.test:8443/admin/users"
    assert _candidate_ports(graph, selected) == {80, 443, 8443}


def test_critical_route_rejects_control_characters_before_queueing():
    with pytest.raises(CriticalRouteTestError, match="Control characters"):
        validate_critical_route_test_target(
            graph_fixture(),
            "https://app.example.test/",
            "critical-route-key",
            "https://app.example.test/admin/users\n?search=ESSCAN_TEST",
        )



def test_batch_plan_selects_only_complete_graph_critical_high_safe_routes():
    from scanner.critical_route_testing import build_critical_route_batch_plan

    graph = graph_fixture()
    graph["nodes"][1]["attributes"]["method"] = "GET"
    graph["nodes"].extend([
        {
            "type": "route",
            "key": "safe-high-route",
            "locator": "https://app.example.test/reports",
            "attributes": {
                "route_risk": "high",
                "route_risk_categories": ["sensitive_data"],
                "observed_method": "GET",
            },
        },
        {
            "type": "api_endpoint",
            "key": "mutating-api-route",
            "locator": "https://app.example.test/admin/users/delete",
            "attributes": {
                "route_risk": "critical",
                "route_risk_categories": ["identity_and_access", "state_changing_action"],
                "method": "DELETE",
            },
        },
        {
            "type": "api_endpoint",
            "key": "post-readonly-api-route",
            "locator": "https://app.example.test/api/users",
            "attributes": {
                "route_risk": "critical",
                "route_risk_categories": ["sensitive_data"],
                "method": "POST",
                "source": "openapi",
            },
        },
        {
            "type": "api_operation",
            "key": "search-users-operation",
            "locator": "https://app.example.test/api/users|POST|searchUsers",
            "attributes": {
                "method": "POST",
                "operation_id": "searchUsers",
                "operation_type": "query",
                "read_only": True,
                "source": "openapi",
            },
        },
        {
            "type": "form",
            "key": "search-users-form",
            "locator": "https://app.example.test/api/users|POST|searchUsersForm",
            "attributes": {
                "method": "POST",
                "operation_id": "searchUsers",
                "operation_type": "query",
                "read_only": True,
                "content_type": "json",
                "body_content_type": "application/json",
                "fields": [
                    {"name": "search", "type": "string", "location": "body"},
                ],
            },
        },
        {
            "type": "api_endpoint",
            "key": "post-unproven-api-route",
            "locator": "https://app.example.test/api/admin",
            "attributes": {
                "route_risk": "critical",
                "route_risk_categories": ["sensitive_data"],
                "method": "POST",
            },
        },
    ])

    graph["edges"] = [{
        "source_key": "post-readonly-api-route",
        "target_key": "search-users-operation",
        "type": "supports_operation",
    }]

    plan = build_critical_route_batch_plan(graph, "https://app.example.test/", max_routes=5)

    assert plan["routes_discovered"] == 5
    assert {item["route_key"] for item in plan["eligible"]} == {
        "critical-route-key", "safe-high-route", "post-readonly-api-route"
    }
    assert {item["reason_code"] for item in plan["skipped"]} >= {
        "state_changing_route", "post_missing_read_only_contract"
    }
    post_route = next(item for item in plan["eligible"] if item["route_key"] == "post-readonly-api-route")
    assert post_route["selected"]["post_contract"]["eligible"] is True
    assert post_route["selected"]["allowed_methods"] == ["POST"]
    post_forms = post_route["selected"]["observed_forms"]
    assert len(post_forms) == 1
    assert post_forms[0]["method"] == "post"
    assert post_forms[0]["read_only"] is True
    assert post_forms[0]["inputs"][0]["name"] == "search"
    assert post_forms[0]["body_template"] == {"search": "ESSCAN_TEST"}


def test_batch_plan_enforces_route_limit_and_records_overflow():
    from scanner.critical_route_testing import build_critical_route_batch_plan

    graph = graph_fixture()
    graph["nodes"][1]["attributes"]["method"] = "GET"
    graph["nodes"].extend([
        {
            "type": "route",
            "key": f"route-{index}",
            "locator": f"https://app.example.test/reports/{index}",
            "attributes": {
                "route_risk": "high",
                "route_risk_categories": ["sensitive_data"],
                "observed_method": "GET",
            },
        }
        for index in range(3)
    ])

    plan = build_critical_route_batch_plan(graph, "https://app.example.test/", max_routes=2)

    assert plan["routes_selected"] == 2
    assert plan["routes_eligible_before_limit"] == 4
    assert sum(item["reason_code"] == "batch_route_limit_reached" for item in plan["skipped"]) == 2


def test_batch_plan_refuses_incomplete_graph():
    from scanner.critical_route_testing import build_critical_route_batch_plan

    graph = graph_fixture()
    graph["completeness"]["complete"] = False

    with pytest.raises(CriticalRouteTestError, match="complete, validated"):
        build_critical_route_batch_plan(graph, "https://app.example.test/")


def test_read_only_post_is_supported_when_contract_evidence_is_explicit():
    from scanner.safe_assessment import check_safe_request

    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/query",
        {"json": {"query": "query Search { users { id } }"}},
        require_explicit_read_only=True,
        assessment_read_only_explicit=True,
    )

    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_post_without_explicit_read_only_contract_is_rejected_in_batch_profile():
    from scanner.safe_assessment import check_safe_request

    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/query",
        {"json": {"query": "query Search { users { id } }"}},
        require_explicit_read_only=True,
        assessment_read_only_explicit=False,
    )

    assert allowed is False
    assert reason == "post_requires_explicit_read_only_metadata"


def test_existing_adaptive_policy_still_supports_post_without_batch_specific_ban():
    from scanner.safe_assessment import check_safe_request

    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"json": {"search": "ESSCAN_TEST"}},
        assessment_read_only=True,
    )

    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_partial_scan_can_build_a_complete_current_route_graph_for_batch_planning():
    # A scan may be partial because one or more engines did not finish while
    # its bounded discovery graph is still complete and safe to plan against.
    results = {
        "scan_stats": {"status": "partial"},
        "context": {
            "urls_found": {"https://app.example.test/admin/users"},
            "apis_found": set(),
            "forms_found": [],
            "js_endpoints": set(),
        },
    }
    graph = build_application_graph(
        "https://app.example.test/",
        {"authorization": True},
        results,
    )

    assert graph["completeness"]["complete"] is True
    plan = build_critical_route_batch_plan(
        graph,
        graph["origin"],
        max_routes=5,
    )
    assert plan["routes_discovered"] == 1
    assert plan["routes_selected"] == 1
    assert plan["eligible"][0]["selected"]["allowed_methods"] == ["GET"]
