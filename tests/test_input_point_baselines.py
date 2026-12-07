"""Baseline fidelity tests for nested JSON input points."""

from scanner.base_module import ScannerModule
from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule


def _scanner_module():
    return ScannerModule.__new__(ScannerModule)


def _adaptive_module():
    return AdaptiveBehaviorModule.__new__(AdaptiveBehaviorModule)


def test_json_baseline_uses_top_level_input_name_when_json_path_is_missing():
    point = {
        "url": "https://app.example.test/api/search",
        "method": "post",
        "param": "page_size",
        "input_location": "body",
        "body_kind": "json",
        "context": {
            "body_template": {"page_size": 25, "filters": {"active": True}},
            "field": {"name": "page_size", "value": "25"},
        },
    }

    value = _scanner_module()._baseline_value(point)

    assert value == 25
    assert isinstance(value, int)


def test_json_baseline_uses_nested_json_path_and_preserves_boolean_type():
    point = {
        "url": "https://app.example.test/api/search",
        "method": "post",
        "param": "active",
        "input_location": "body",
        "body_kind": "json",
        "context": {
            "json_path": ["filters", "active"],
            "body_template": {"page_size": 25, "filters": {"active": True}},
            "field": {"name": "active", "value": "true"},
        },
    }

    assert _scanner_module()._baseline_value(point) is True
    assert _adaptive_module()._raw_baseline_value(point) is True


def test_json_explicit_null_is_not_replaced_by_the_field_text_value():
    point = {
        "url": "https://app.example.test/api/search",
        "method": "post",
        "param": "cursor",
        "input_location": "body",
        "body_kind": "json",
        "context": {
            "body_template": {"cursor": None},
            "field": {"name": "cursor", "value": "previous-cursor"},
        },
    }

    assert _scanner_module()._baseline_value(point) is None
    assert _adaptive_module()._raw_baseline_value(point) is None


def test_adaptive_json_baseline_does_not_return_the_entire_body_object():
    point = {
        "url": "https://app.example.test/api/search",
        "method": "post",
        "param": "limit",
        "input_location": "body",
        "body_kind": "json",
        "context": {
            "body_template": {"limit": 10, "filters": {"active": True}},
            "field": {"name": "limit", "value": "10"},
        },
    }

    value = _adaptive_module()._raw_baseline_value(point)

    assert value == 10
    assert not isinstance(value, dict)
