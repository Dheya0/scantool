"""Validation tests for opt-in critical-route active testing."""

import pytest

from scanner.critical_route_testing import (
    CriticalRouteTestError,
    validate_critical_route_test_target,
)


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
