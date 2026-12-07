"""Tests for read-only TOCTOU/race-condition surface analysis."""

import logging

from scanner.modules.RaceConditionModule import RaceConditionModule


class FakeContext:
    def __init__(self, points, options=None):
        self.options = options or {}
        self.remaining_scan_seconds = 60
        self.points = points
        self.shared = {}
        self.findings = []
        self.requests = []

    def add_vulnerability(self, **finding):
        self.findings.append(finding)

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def make_request(self, *args, **kwargs):
        self.requests.append((args, kwargs))
        raise AssertionError("default race assessment must not send state-changing requests")


def _module(context):
    module = RaceConditionModule.__new__(RaceConditionModule)
    module.context = context
    module.logger = logging.getLogger("race-adaptive-test")
    module._collect_injection_points = lambda: context.points
    return module


def test_default_race_scan_only_maps_stateful_toctou_surfaces():
    points = [
        {
            "url": "https://app.example.test/api/v2/orders/create",
            "method": "post",
            "param": "quantity",
            "input_location": "body",
            "context": {
                "operation_type": "mutation",
                "operation_id": "createOrder",
                "operation_summary": "Create an order",
                "inputs": [
                    {"name": "product_id", "value": "synthetic-1"},
                    {"name": "quantity", "value": 1},
                ],
            },
        },
        {
            "url": "https://app.example.test/api/search",
            "method": "post",
            "param": "filter",
            "input_location": "body",
            "context": {
                "operation_type": "query",
                "read_only": True,
                "inputs": [{"name": "filter", "value": "all"}],
            },
        },
    ]
    context = FakeContext(points)
    _module(context).run()

    candidates = context.shared["race_condition_review_candidates"]
    summary = context.shared["race_condition_adaptive_summary"]

    assert len(candidates) == 1
    assert candidates[0]["operation_id"] == "createOrder"
    assert "api_operation:mutation" in candidates[0]["stateful_signals"]
    assert candidates[0]["race_requests_sent"] is False
    assert candidates[0]["state_change_attempted"] is False
    assert summary["concurrent_requests_sent"] == 0
    assert summary["state_change_attempted"] is False
    assert context.requests == []
    assert len(context.findings) == 1
    assert context.findings[0]["name"] == "Race Condition / TOCTOU Review Candidate"
    assert context.findings[0]["severity"] == "Info"


def test_stateful_route_and_business_field_vocabulary_identify_review_candidates():
    stateful, reasons = RaceConditionModule._classify_stateful_operation({
        "url": "https://app.example.test/api/v1/coupon/apply",
        "method": "post",
        "param": "coupon_code",
        "context": {"inputs": [{"name": "coupon_code"}]},
    })
    assert stateful is True
    assert "route_action:apply" in reasons
    assert "business_field:coupon" in reasons


def test_read_only_query_is_not_classified_as_a_race_operation():
    stateful, reasons = RaceConditionModule._classify_stateful_operation({
        "url": "https://app.example.test/graphql",
        "method": "post",
        "param": "filter",
        "context": {
            "operation_type": "query",
            "read_only": True,
            "inputs": [{"name": "filter"}],
        },
    })
    assert stateful is False
    assert reasons == []


def test_stateful_operation_is_not_hidden_by_conflicting_query_flag():
    stateful, reasons = RaceConditionModule._classify_stateful_operation({
        "url": "https://app.example.test/graphql",
        "method": "post",
        "param": "amount",
        "context": {
            "operation_type": "mutation",
            "read_only": True,
            "inputs": [{"name": "amount"}],
        },
    })
    assert stateful is True
    assert "api_operation:mutation" in reasons
    assert "business_field:amount" in reasons


def test_inventory_does_not_retain_submitted_business_values():
    context = FakeContext([{
        "url": "https://app.example.test/api/v1/transfer",
        "method": "post",
        "param": "amount",
        "context": {
            "inputs": [{"name": "amount", "value": "999999"}],
        },
    }])
    _module(context).run()

    rendered = repr(context.shared["race_condition_review_candidates"])
    assert "999999" not in rendered



def test_inventory_includes_legacy_state_changing_get_routes_without_calling_them():
    context = FakeContext([{
        "url": "https://app.example.test/api/v1/coupon/redeem",
        "method": "get",
        "param": "coupon_code",
        "context": {"inputs": [{"name": "coupon_code"}]},
    }])

    _module(context).run()

    candidates = context.shared["race_condition_review_candidates"]
    assert len(candidates) == 1
    assert candidates[0]["method"] == "GET"
    assert "route_action:redeem" in candidates[0]["stateful_signals"]
    assert candidates[0]["race_requests_sent"] is False
    assert context.requests == []



def test_active_scan_mode_still_requires_both_race_fixture_flags():
    context = FakeContext(
        [{
            "url": "https://app.example.test/api/v1/orders/create",
            "method": "post",
            "param": "quantity",
            "context": {
                "operation_type": "mutation",
                "inputs": [{"name": "quantity"}],
            },
        }],
        options={"assessment_mode": "active", "race_condition_active_enabled": True},
    )
    module = _module(context)

    module.run()

    assert context.shared["race_condition_adaptive_summary"]["state_change_attempted"] is False
    assert context.requests == []


def test_race_burst_requires_explicit_isolated_fixture_and_active_opt_in():
    context = FakeContext(
        [{
            "url": "https://app.example.test/api/v1/orders/create",
            "method": "post",
            "param": "quantity",
            "context": {"operation_type": "mutation"},
        }],
        options={
            "assessment_mode": "active",
            "race_condition_active_enabled": True,
            "race_condition_isolated_fixture": True,
        },
    )
    module = _module(context)
    triggered = []
    module._test_race_point = lambda point: triggered.append(point)

    module.run()

    assert len(triggered) == 1
    assert context.requests == []
