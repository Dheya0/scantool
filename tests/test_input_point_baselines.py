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



class _ContextWithForms:
    def __init__(self, forms):
        self._forms = forms

    def get_shared_data(self, key, default=None):
        if key == "forms_found":
            return self._forms
        if key == "urls_found":
            return set()
        return default

    @property
    def browser_replay_forms(self):
        return []


def test_openapi_query_operation_metadata_reaches_adaptive_post_classifier():
    from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule

    form = {
        "url": "https://app.example.test/api/v2/catalog/items",
        "method": "post",
        "content_type": "json",
        "body_template": {"query": "books"},
        "operation": {
            "operationId": "searchCatalog",
            "operation_type": "query",
            "summary": "Search catalogue items",
        },
        "inputs": [{
            "name": "query",
            "in": "body",
            "json_path": ["query"],
            "value": "books",
        }],
    }
    module = _scanner_module()
    module.context = _ContextWithForms([form])

    points = module._collect_injection_points()

    assert len(points) == 1
    assert points[0]["context"]["operation_type"] == "query"
    assert points[0]["context"]["read_only"] is True
    assert AdaptiveBehaviorModule._is_read_only_post(points[0]) is True


def test_openapi_mutation_operation_is_not_mislabeled_read_only():
    form = {
        "url": "https://app.example.test/api/v2/catalog/items",
        "method": "post",
        "content_type": "json",
        "body_template": {"name": "book"},
        "operation": {
            "operationId": "createCatalogItem",
            "operation_type": "mutation",
        },
        "inputs": [{
            "name": "name",
            "in": "body",
            "json_path": ["name"],
            "value": "book",
        }],
    }
    module = _scanner_module()
    module.context = _ContextWithForms([form])

    point = module._collect_injection_points()[0]

    assert point["context"]["operation_type"] == "mutation"
    assert point["context"]["read_only"] is False
    assert not AdaptiveBehaviorModule._is_read_only_post(point)
