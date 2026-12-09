"""Regression tests for explicit critical-route approval policy."""

from scanner.safe_assessment import (
    is_critical_route,
    is_critical_route_active_test_allowed,
    is_critical_route_test_authorized,
)


def test_sensitive_application_paths_are_classified_for_separate_approval():
    critical = [
        "https://app.example.test/admin/users",
        "https://app.example.test/api/payments/transfer",
        "https://app.example.test/accounts/export",
        "https://app.example.test/oauth/authorize",
        "https://app.example.test/documents/download",
    ]
    standard = [
        "https://app.example.test/catalog",
        "https://app.example.test/help/faq",
        "https://app.example.test/static/app.js",
    ]
    assert all(is_critical_route(url) for url in critical)
    assert all(not is_critical_route(url) for url in standard)


def test_critical_route_never_becomes_allowed_without_audited_exact_path_consent():
    url = "https://app.example.test/admin/users/123"
    assert not is_critical_route_test_authorized(url, {})
    assert not is_critical_route_active_test_allowed(url, {})

    missing_parent = {
        "critical_route_test": True,
        "critical_route_asset_key": "route-asset",
        "scope_paths": ["/admin/users/123"],
    }
    assert not is_critical_route_test_authorized(url, missing_parent)

    missing_asset = {
        "critical_route_test": True,
        "critical_route_parent_scan_id": "source-scan",
        "scope_paths": ["/admin/users/123"],
    }
    assert not is_critical_route_test_authorized(url, missing_asset)


def test_only_the_approved_child_scan_path_can_test_a_critical_route():
    url = "https://app.example.test/admin/users/123"
    approved = {
        "critical_route_test": True,
        "critical_route_parent_scan_id": "source-scan",
        "critical_route_asset_key": "route-asset",
        "scope_paths": ["/admin/users/123"],
    }
    assert is_critical_route_test_authorized(url, approved)
    assert is_critical_route_active_test_allowed(url, approved)
    assert not is_critical_route_test_authorized(
        "https://app.example.test/admin/users/124",
        approved,
    )
    assert not is_critical_route_test_authorized(
        "https://app.example.test/admin/roles",
        approved,
    )


def test_ordinary_routes_remain_under_the_existing_safe_request_policy():
    url = "https://app.example.test/catalog/search"
    assert not is_critical_route(url)
    assert is_critical_route_active_test_allowed(url, {})


def test_sensitive_query_object_references_require_separate_approval():
    for key in (
        "user_id", "account_id", "customer_id", "tenant_id",
        "owner_id", "role_id", "payment_id", "document_id",
        "access_token", "session",
    ):
        url = f"https://app.example.test/api/lookup?{key}=fixture"
        assert is_critical_route(url), url
        assert not is_critical_route_active_test_allowed(url, {}), url


def test_sensitive_query_route_is_allowed_only_for_exact_approved_path():
    url = "https://app.example.test/api/lookup?user_id=fixture"
    approved = {
        "critical_route_test": True,
        "critical_route_parent_scan_id": "source-scan",
        "critical_route_asset_key": "route-asset",
        "scope_paths": ["/api/lookup"],
    }
    assert is_critical_route_active_test_allowed(url, approved)
    assert not is_critical_route_active_test_allowed(
        "https://app.example.test/api/other?user_id=fixture", approved
    )


def test_central_request_gate_blocks_critical_routes_in_every_scan_profile(monkeypatch):
    import logging
    import threading

    import scanner.scanner_core as scanner_core

    monkeypatch.setattr(scanner_core, "redis_client", None)
    scanner = object.__new__(scanner_core.EthicalSecurityScannerV7)
    scanner.options = {"assessment_mode": "full"}
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {}}
    scanner.logger = logging.getLogger("critical-route-central-gate-test")

    allowed = scanner._safe_request_permitted(
        "GET", "https://app.example.test/api/lookup?user_id=fixture", {}
    )
    assert allowed is False
    assert scanner.results["scan_stats"]["critical_route_policy_blocks"] == 1
    assert scanner.results["scan_stats"]["requests_blocked"] == 1


def test_central_request_gate_accepts_only_the_audited_exact_critical_path(monkeypatch):
    import logging
    import threading

    import scanner.scanner_core as scanner_core

    monkeypatch.setattr(scanner_core, "redis_client", None)
    scanner = object.__new__(scanner_core.EthicalSecurityScannerV7)
    scanner.options = {
        "assessment_mode": "full",
        "critical_route_test": True,
        "critical_route_parent_scan_id": "source-scan",
        "critical_route_asset_key": "route-asset",
        "scope_paths": ["/api/lookup"],
    }
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {}}
    scanner.logger = logging.getLogger("critical-route-central-gate-allowed-test")

    assert scanner._safe_request_permitted(
        "GET", "https://app.example.test/api/lookup?user_id=fixture", {}
    )
    assert not scanner._safe_request_permitted(
        "GET", "https://app.example.test/api/other?user_id=fixture", {}
    )


def test_full_scan_profile_cannot_send_stateful_request_body_fields(monkeypatch):
    import logging
    import threading

    import scanner.scanner_core as scanner_core

    monkeypatch.setattr(scanner_core, "redis_client", None)
    scanner = object.__new__(scanner_core.EthicalSecurityScannerV7)
    scanner.options = {"assessment_mode": "full"}
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {}}
    scanner.logger = logging.getLogger("full-profile-stateful-body-test")

    allowed = scanner._safe_request_permitted(
        "POST",
        "https://app.example.test/api/search",
        {"json": {"action": "delete"}},
    )
    assert allowed is False
    assert scanner.results["scan_stats"]["stateful_operation_parameter_blocks"] == 1


def test_full_profile_blocks_query_driven_state_transition_route(monkeypatch):
    import logging
    import threading

    import scanner.scanner_core as scanner_core

    monkeypatch.setattr(scanner_core, "redis_client", None)
    scanner = object.__new__(scanner_core.EthicalSecurityScannerV7)
    scanner.options = {"assessment_mode": "full"}
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {}}
    scanner.logger = logging.getLogger("full-profile-query-action-test")

    allowed = scanner._safe_request_permitted(
        "GET", "https://app.example.test/api/search?action=deleteUser", {}
    )
    assert allowed is False
    assert scanner.results["scan_stats"]["stateful_route_policy_blocks"] == 1
    assert scanner.results["scan_stats"]["requests_blocked"] == 1
