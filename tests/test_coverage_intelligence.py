"""Regression tests for per-asset and per-input coverage accounting."""

from scanner.coverage_intelligence import build_asset_coverage


TARGET = "https://app.example.test/search"


def _graph():
    return {
        "fingerprint": "a" * 64,
        "nodes": [
            {
                "key": "route-key", "type": "route", "label": "/search",
                "locator": TARGET,
                "attributes": {"source": "crawler"},
            },
            {
                "key": "form-key", "type": "form", "label": "GET /search",
                "locator": TARGET + "|GET|form-fingerprint",
                "attributes": {"method": "GET", "source": "html_form"},
            },
            {
                "key": "field-key", "type": "input_field", "label": "q",
                "locator": TARGET + "|GET|query:q",
                "attributes": {"location": "query", "source": "html_form"},
            },
            {
                "key": "script-key", "type": "javascript_asset",
                "label": "/static/app.js",
                "locator": "https://app.example.test/static/app.js",
                "attributes": {"source": "crawler"},
            },
        ],
        "edges": [
            {
                "source_key": "route-key", "target_key": "form-key",
                "type": "accepts_input",
            },
            {
                "source_key": "form-key", "target_key": "field-key",
                "type": "contains_input",
            },
        ],
    }


def _module_coverage():
    return {
        "scheduled_modules": [
            "SQLInjectionModuleV5", "XSSModuleV5", "SSRFModule",
        ],
        "module_states": {
            "SQLInjectionModuleV5": "completed",
            "XSSModuleV5": "skipped",
            "SSRFModule": "failed",
        },
        "module_state_details": {
            "XSSModuleV5": "Disabled by the selected scan profile.",
            "SSRFModule": "The engine raised a transport initialization error.",
        },
        "module_execution_records": {
            "XSSModuleV5": {"reason_code": "profile_policy_skip"},
            "SSRFModule": {"reason_code": "module_initialization_error"},
        },
    }


def test_successful_detection_request_covers_asset_and_matching_input_only():
    observations = [{
        "asset_locator": TARGET,
        "module": "SQLInjectionModuleV5",
        "stage": "detection",
        "method": "GET",
        "authentication_context": "authenticated",
        "outcome": "response_received",
        "status_code": 200,
        "input_names": [{"name": "q", "location": "query"}],
        "probe_kind": "baseline",
        "observed_at": "2026-12-13T19:00:00+00:00",
    }]

    report = build_asset_coverage(_graph(), observations, _module_coverage())

    by_key = {item["asset_key"]: item for item in report["assets"]}
    assert by_key["route-key"]["coverage_state"] == "tested"
    assert by_key["route-key"]["test_count"] == 1
    assert by_key["route-key"]["authentication_contexts"] == ["authenticated"]
    assert by_key["form-key"]["coverage_state"] == "tested"
    assert by_key["field-key"]["coverage_state"] == "tested"
    assert by_key["field-key"]["tested_parameters"] == ["q"]
    assert by_key["script-key"]["coverage_state"] == "inventory_only"
    assert report["counts"]["tested_input_fields"] == 1
    assert report["counts"]["testable_assets"] == 3
    assert report["status"] == "complete"


def test_discovery_request_is_not_counted_as_security_test():
    observations = [{
        "asset_locator": TARGET,
        "module": "UniversalCrawlerModule",
        "stage": "discovery",
        "method": "GET",
        "authentication_context": "unauthenticated",
        "outcome": "response_received",
        "status_code": 200,
        "input_names": [{"name": "q", "location": "query"}],
    }]

    report = build_asset_coverage(_graph(), observations, _module_coverage())
    by_key = {item["asset_key"]: item for item in report["assets"]}

    assert by_key["route-key"]["coverage_state"] == "not_tested"
    assert by_key["route-key"]["discovery_request_count"] == 1
    assert by_key["field-key"]["coverage_state"] == "not_tested"
    assert report["counts"]["tested_assets"] == 0
    assert report["status"] == "partial"


def test_blocked_or_failed_request_does_not_inflate_tested_coverage():
    observations = [{
        "asset_locator": TARGET,
        "module": "SQLInjectionModuleV5",
        "stage": "detection",
        "method": "GET",
        "authentication_context": "unauthenticated",
        "outcome": "policy_blocked",
        "status_code": None,
        "input_names": [{"name": "q", "location": "query"}],
    }]

    report = build_asset_coverage(_graph(), observations, _module_coverage())
    by_key = {item["asset_key"]: item for item in report["assets"]}

    assert by_key["route-key"]["coverage_state"] == "not_tested"
    assert by_key["route-key"]["failed_or_blocked_attempt_count"] == 1
    assert by_key["field-key"]["coverage_state"] == "not_tested"
    assert report["counts"]["tested_assets"] == 0
    assert report["status"] == "partial"


def test_successful_request_with_unrelated_input_does_not_cover_field():
    observations = [{
        "asset_locator": TARGET,
        "module": "SQLInjectionModuleV5",
        "stage": "detection",
        "method": "GET",
        "authentication_context": "unauthenticated",
        "outcome": "response_received",
        "status_code": 200,
        "input_names": [{"name": "sort", "location": "query"}],
    }]

    report = build_asset_coverage(_graph(), observations, _module_coverage())
    by_key = {item["asset_key"]: item for item in report["assets"]}

    assert by_key["route-key"]["coverage_state"] == "tested"
    assert by_key["field-key"]["coverage_state"] == "not_tested"
    assert report["counts"]["tested_input_fields"] == 0
    assert report["status"] == "partial"


def test_untested_assets_explain_failed_and_skipped_modules():
    report = build_asset_coverage(_graph(), [], _module_coverage())

    by_key = {item["asset_key"]: item for item in report["assets"]}
    route_gaps = by_key["route-key"]["relevant_module_gaps"]
    reasons = {item["module"]: item["reason_code"] for item in route_gaps}

    assert by_key["route-key"]["reason_code"] == "no_matching_detection_request"
    assert reasons["XSSModuleV5"] == "profile_policy_skip"
    assert reasons["SSRFModule"] == "module_initialization_error"
    assert report["module_gaps"]
    assert report["counts"]["untested_assets"] == 3


def test_unknown_or_inventory_only_assets_do_not_inflate_coverage_denominator():
    graph = {
        "nodes": [
            {"key": "host", "type": "host", "label": "app.example.test", "locator": "app.example.test", "attributes": {}},
            {"key": "tech", "type": "technology", "label": "Python", "locator": "python", "attributes": {}},
        ],
        "edges": [],
    }

    report = build_asset_coverage(graph, [], {})

    assert report["status"] == "not_assessed"
    assert report["counts"]["testable_assets"] == 0
    assert report["counts"]["inventory_only_assets"] == 2
    assert report["coverage_percent"] is None



def test_form_and_input_coverage_respects_inherited_http_method():
    observations = [{
        "asset_locator": TARGET,
        "module": "SQLInjectionModuleV5",
        "stage": "detection",
        "method": "POST",
        "authentication_context": "unauthenticated",
        "outcome": "response_received",
        "status_code": 200,
        "input_names": [{"name": "q", "location": "query"}],
    }]

    report = build_asset_coverage(_graph(), observations, _module_coverage())
    by_key = {item["asset_key"]: item for item in report["assets"]}

    # The generic route was reached, but the GET form/input was not exercised
    # by an unrelated POST request to the same URL.
    assert by_key["route-key"]["coverage_state"] == "tested"
    assert by_key["form-key"]["coverage_state"] == "not_tested"
    assert by_key["field-key"]["coverage_state"] == "not_tested"
    assert report["status"] == "partial"
