"""Regression tests for signature-independent adaptive behavior discovery."""

from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule


class FakeResponse:
    def __init__(self, status, text, url, headers=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = headers or {"Content-Type": "text/plain"}


class FakeContext:
    def __init__(self, behavior="stable", options=None):
        self.target_url = "https://app.example.test/"
        self.shared = {
            "urls_found": {"https://app.example.test/search?q=base"},
            "forms_found": [],
        }
        self.options = options or {}
        self.behavior = behavior
        self.calls = []
        self.findings = []
        self._response_count = 0
        self.remaining_scan_seconds = 300

    def is_in_scope(self, url):
        return url.startswith("https://app.example.test/")

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **kwargs):
        self.findings.append(kwargs)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        self._response_count += 1
        if self.behavior == "one_probe_failure" and self._response_count == 3:
            return None
        query = parse_qs(urlparse(url).query, keep_blank_values=True)
        value = query.get("q", [""])[0]

        if self.behavior == "unknown_change" and value != "base":
            return FakeResponse(500, "unexpected server failure with a new response shape", url)
        if self.behavior == "unstable_baseline" and self._response_count == 2:
            return FakeResponse(302, "", url, {"Location": "/alternate", "Content-Type": "text/plain"})
        if self.behavior == "stable_json":
            return FakeResponse(200, '{"ok":true,"data":{"id":1}}', url, {"Content-Type": "application/json"})
        return FakeResponse(200, "stable response content", url)


def make_module(context):
    module = AdaptiveBehaviorModule.__new__(AdaptiveBehaviorModule)
    module.context = context
    module.logger = __import__("logging").getLogger("adaptive-tests")
    return module


def test_synthesizes_contextual_probes_from_input_shape_without_payload_catalog():
    string_probes = AdaptiveBehaviorModule._generate_probes("abc-12")
    string_kinds = {kind for kind, _ in string_probes}
    assert "shape_preserving_substitution" in string_kinds
    assert "empty_boundary" in string_kinds
    assert "whitespace_boundary" in string_kinds
    assert "quote_boundary" in string_kinds
    assert all(not any(token in str(value).lower() for token in ("<script", "union select", "sleep("))
               for _, value in string_probes)

    assert AdaptiveBehaviorModule._generate_probes(12) == [
        ("numeric_neighbor", 13),
        ("numeric_zero_boundary", 0),
    ]
    assert AdaptiveBehaviorModule._generate_probes(True)[0] == (
        "boolean_toggle", False
    )


def test_probe_synthesis_uses_declared_enum_and_length_constraints():
    point = {
        "context": {
            "field": {
                "type": "string",
                "maxLength": 9,
                "enum": ["draft", "published"],
            }
        }
    }
    probes = AdaptiveBehaviorModule._generate_probes("draft", point)
    kinds = {kind for kind, _ in probes}
    assert "declared_enum_alternative" in kinds
    assert "declared_length_boundary" in kinds


def test_reasoning_maps_observed_response_deltas_to_new_hypotheses():
    hypotheses = AdaptiveBehaviorModule._derive_hypotheses(
        ["status_transition", "json_contract_change"],
        {"input_location": "body"},
    )
    assert "input_validation_or_server_error_branch" in hypotheses
    assert "input_type_or_schema_dispatch_branch" in hypotheses
    assert "body_specific_input_handling" in hypotheses


def test_detects_unclassified_behavior_from_differential_response():
    context = FakeContext(behavior="unknown_change")
    make_module(context).run()

    summary = context.shared["adaptive_behavior_summary"]
    assert summary["candidate_count"] == 1
    assert summary["confirmed_anomalies"] == 1
    assert summary["independently_corroborated_candidates"] == 1
    assert summary["probes_sent"] >= 5
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "Unclassified Application Behavior Anomaly"
    assert finding["severity"] == "Info"
    assert finding["cwe"] is None
    assert finding["evidence"]["finding_type"] == "unclassified_behavioral_candidate"
    assert "status_transition" in finding["evidence"]["comparison"]["signals"]
    assert finding["evidence"]["comparison"]["independent_probe_corroboration"] is True


def test_adaptive_behavior_candidates_do_not_persist_raw_probe_values():
    context = FakeContext()
    module = make_module(context)
    probe_value = "private-user-input@example.test"
    module._report_candidate(
        {
            "url": "https://app.example.test/search",
            "param": "q",
            "input_location": "query",
            "method": "get",
            "context": {"source": "observed_form"},
        },
        {"status": 200, "length": 12, "body_hash": "baseline-hash"},
        0.05,
        0.34,
        {
            "probe_value": AdaptiveBehaviorModule._safe_probe_label(probe_value),
            "raw_value": probe_value,
            "probe_kind": "shape_preserving_substitution",
            "probe_status": 500,
            "probe_length": 24,
            "probe_hash": "probe-hash",
            "score": 0.8,
            "signals": ["status_transition"],
            "independent_corroboration": True,
            "confirmation": {"confirmed_behavioral_anomaly": True},
        },
        2,
    )

    evidence = context.findings[0]["evidence"]
    assert evidence["probe_value_redacted"] is True
    assert evidence["payload_sent"]["sha256"]
    assert evidence["payload_sent"]["length"] > 0
    assert probe_value not in repr(evidence)


def test_stable_response_does_not_create_a_candidate():
    context = FakeContext(behavior="stable")
    make_module(context).run()

    assert context.shared["adaptive_behavior_summary"]["candidate_count"] == 0
    assert context.findings == []


def test_noisy_baseline_is_not_misreported_as_a_candidate():
    context = FakeContext(behavior="unstable_baseline")
    make_module(context).run()

    summary = context.shared["adaptive_behavior_summary"]
    assert summary["unstable_baselines"] == 1
    assert summary["candidate_count"] == 0
    assert context.findings == []
    assert len(context.calls) == 2


def test_post_is_allowed_only_for_query_style_read_only_routes():
    stateful = FakeContext()
    stateful.shared["urls_found"] = set()
    stateful.shared["forms_found"] = [{
        "url": "https://app.example.test/account/update",
        "method": "post",
        "inputs": [{"name": "display_name", "in": "body", "value": "alice"}],
    }]
    make_module(stateful).run()
    assert stateful.calls == []
    assert stateful.shared["adaptive_behavior_summary"]["skipped_stateful"] == 1

    query = FakeContext()
    query.shared["urls_found"] = set()
    query.shared["forms_found"] = [{
        "url": "https://app.example.test/api/search",
        "method": "post",
        "read_only": True,
        "inputs": [{"name": "q", "in": "body", "value": "alice"}],
    }]
    make_module(query).run()
    assert query.calls
    assert all(call[0] == "post" for call in query.calls)


def test_post_classifier_requires_explicit_read_only_metadata_and_rejects_risky_routes():
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/search",
        "param": "q",
        "context": {},
    })
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/search",
        "param": "q",
        "context": {"read_only": True},
    })
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/graphql",
        "param": "query",
        "context": {"operation_type": "query"},
    })
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/account/confirm",
        "param": "q",
        "context": {"read_only": True, "operation_type": "query"},
    })
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/search",
        "param": "q",
        "context": {"read_only": True, "operation_type": "mutation"},
    })


def test_sensitive_parameters_and_cookies_are_not_mutated():
    context = FakeContext()
    context.shared["urls_found"] = {
        "https://app.example.test/search?session_id=private",
        "https://app.example.test/search?q=base",
    }
    make_module(context).run()

    summary = context.shared["adaptive_behavior_summary"]
    assert summary["skipped_sensitive"] == 1
    assert summary["candidate_count"] == 0



def test_high_risk_routes_and_action_inputs_are_not_mutated():
    assert AdaptiveBehaviorModule._is_high_risk_route(
        "https://app.example.test/account/logout", "display_name"
    )
    assert AdaptiveBehaviorModule._is_high_risk_route(
        "https://app.example.test/search", "payment_action"
    )



def test_json_body_probe_generation_preserves_and_varies_primitive_types():
    point = {
        "input_location": "body",
        "body_kind": "json",
        "context": {"field": {"type": "integer"}},
    }
    probes = AdaptiveBehaviorModule._generate_probes("41", point)
    values = dict(probes)
    assert values["json_string_to_integer"] == 41
    assert "json_string_to_null" in values

    ordered = AdaptiveBehaviorModule._prioritize_probes(
        probes,
        point,
        {"content_type": "application/json"},
    )
    assert ordered[0][0].startswith("json_")


def test_json_boolean_and_numeric_type_boundaries_are_generated():
    point = {"input_location": "body", "body_kind": "json", "context": {"field": {"type": "boolean"}}}
    bool_probes = dict(AdaptiveBehaviorModule._generate_probes("true", point))
    assert bool_probes["json_string_to_boolean"] is True

    number_probes = dict(AdaptiveBehaviorModule._generate_probes(12, point))
    assert number_probes["json_integer_to_string"] == "12"
    assert "json_integer_to_null" in number_probes


def test_security_policy_header_transitions_contribute_to_behavioral_distance():
    before = FakeResponse(
        200, '{"ok":true}', "https://app.example.test/search",
        {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "https://client.example",
            "Cache-Control": "private",
            "Content-Security-Policy": "default-src 'self'",
        },
    )
    after = FakeResponse(
        200, '{"ok":true}', "https://app.example.test/search",
        {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "public",
        },
    )

    left = AdaptiveBehaviorModule._profile(before)
    right = AdaptiveBehaviorModule._profile(after)
    score, signals = AdaptiveBehaviorModule._distance(left, right)

    assert score >= 0.30
    assert "access_control_policy_transition" in signals
    assert "cache_policy_transition" in signals
    assert "security_header_transition" in signals


def test_security_header_hypotheses_are_exposed_in_reasoning_trace():
    hypotheses = AdaptiveBehaviorModule._derive_hypotheses(
        [
            "access_control_policy_transition",
            "cache_policy_transition",
            "security_header_transition",
        ],
        {"input_location": "query"},
    )
    assert "authentication_or_cross_origin_policy_branch" in hypotheses
    assert "cache_variance_or_cache_key_behavior" in hypotheses
    assert "input_dependent_security_header_policy" in hypotheses



def test_post_read_only_classification_uses_api_operation_metadata():
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/v2/catalog/items",
        "method": "post",
        "context": {"operation_type": "query", "read_only": True},
    })
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/v2/catalog/items/confirm",
        "method": "post",
        "context": {"operation_type": "query", "read_only": True},
    })



def test_followup_probe_order_adapts_to_first_observed_signal():
    probes = [
        ("shape_preserving_substitution", "abc"),
        ("empty_boundary", ""),
        ("numeric_string_neighbor", "13"),
        ("quote_boundary", "abc'"),
    ]
    ordered = AdaptiveBehaviorModule._prioritize_followup_probes(
        probes,
        ["status_transition"],
        {"input_location": "query"},
        {"content_type": "text/plain"},
    )
    assert ordered[0][0] == "numeric_string_neighbor"
    assert ordered[1][0] == "empty_boundary"



def test_graphql_mutations_are_never_classified_as_read_only_post():
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/graphql",
        "method": "post",
        "context": {"operation_type": "mutation", "read_only": True},
    }) is False
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/graphql",
        "method": "post",
        "context": {"operation_type": "query"},
    }) is True
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/payment-methods",
        "method": "post",
        "context": {"operation_type": "query"},
    }) is True

def test_evidence_plan_prioritizes_matching_read_only_assets_only():
    context = FakeContext()
    module = make_module(context)
    points = [
        {
            "url": "https://app.example.test/catalog?q=base",
            "method": "GET",
            "param": "q",
            "input_location": "query",
        },
        {
            "url": "https://app.example.test/api/search/",
            "method": "GET",
            "param": "term",
            "input_location": "query",
        },
    ]
    plan = {
        "status": "ready",
        "tasks": [
            {
                "id": "catalog-low",
                "target_locator": "https://app.example.test/catalog",
                "method": "GET",
                "decision": "read_only_candidate",
                "execution_performed": False,
                "priority_score": 42,
                "family": "endpoint_surface_review",
                "candidate_modules": ["AdaptiveBehaviorModule"],
            },
            {
                "id": "search-high",
                "target_locator": "https://app.example.test/api/search",
                "method": "GET",
                "decision": "read_only_candidate",
                "execution_performed": False,
                "priority_score": 91,
                "family": "api_input_contract_review",
                "candidate_modules": ["AdaptiveBehaviorModule"],
            },
            {
                "id": "search-sensitive",
                "target_locator": "https://app.example.test/api/search",
                "method": "GET",
                "decision": "requires_operator_approval",
                "execution_performed": False,
                "priority_score": 100,
                "family": "authorization_boundary_review",
                "candidate_modules": ["AdaptiveBehaviorModule"],
            },
        ],
    }

    ordered, metrics = module._prioritize_points_with_plan(points, plan)

    assert ordered[0]["url"].startswith("https://app.example.test/api/search")
    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["search-high"]
    assert ordered[0]["_adaptive_test_plan"]["priority_score"] == 91
    assert ordered[1]["_adaptive_test_plan"]["priority_score"] == 42
    assert metrics["planned_points_matched"] == 2
    assert metrics["planned_points_selected"] == 2
    assert metrics["plan_driven_point_ordering"] is True
    assert metrics["adaptive_plan_read_only_tasks"] == 2


def test_evidence_plan_route_matching_is_strict_about_origin_and_method():
    module = make_module(FakeContext())
    points = [
        {"url": "https://app.example.test/api/search", "method": "GET", "param": "q"},
        {"url": "https://other.example.test/api/search", "method": "GET", "param": "q"},
        {"url": "https://app.example.test/api/search", "method": "POST", "param": "q"},
    ]
    plan = {
        "status": "ready",
        "tasks": [{
            "id": "safe-search",
            "target_locator": "https://app.example.test/api/search",
            "method": "GET",
            "decision": "read_only_candidate",
            "execution_performed": False,
            "priority_score": 88,
            "family": "api_input_contract_review",
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }],
    }

    ordered, metrics = module._prioritize_points_with_plan(points, plan)

    assert ordered[0]["url"] == "https://app.example.test/api/search"
    assert sum(bool(item.get("_adaptive_test_plan")) for item in ordered) == 1
    assert metrics["planned_points_matched"] == 1


def test_incomplete_or_executed_plan_never_changes_adaptive_point_order():
    module = make_module(FakeContext())
    points = [
        {"url": "https://app.example.test/z", "method": "GET", "param": "q"},
        {"url": "https://app.example.test/a", "method": "GET", "param": "q"},
    ]
    ordered, metrics = module._prioritize_points_with_plan(
        points,
        {"status": "incomplete_graph", "tasks": [{
            "id": "not-ready", "target_locator": "https://app.example.test/z",
            "method": "GET", "decision": "read_only_candidate",
            "execution_performed": False, "priority_score": 99,
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }]},
    )
    assert [item["url"] for item in ordered] == [
        "https://app.example.test/a", "https://app.example.test/z"
    ]
    assert metrics["planned_points_matched"] == 0
    assert metrics["plan_driven_point_ordering"] is False

def test_evidence_plan_matches_parameterized_route_template_by_one_segment():
    module = make_module(FakeContext())
    points = [
        {"url": "https://app.example.test/catalog/123?view=compact", "method": "GET", "param": "view"},
        {"url": "https://app.example.test/catalog/123/history", "method": "GET", "param": "view"},
    ]
    plan = {
        "status": "ready",
        "tasks": [{
            "id": "record-detail",
            "target_locator": "https://app.example.test/catalog/{id}",
            "method": "GET",
            "decision": "read_only_candidate",
            "execution_performed": False,
            "priority_score": 82,
            "family": "api_input_contract_review",
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }],
    }

    ordered, metrics = module._prioritize_points_with_plan(points, plan)

    assert ordered[0]["url"].startswith("https://app.example.test/catalog/123?")
    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["record-detail"]
    assert "AdaptiveBehaviorModule" in plan["tasks"][0]["candidate_modules"]
    assert metrics["planned_points_matched"] == 1

def test_plan_priority_never_promotes_sensitive_stateful_or_critical_points():
    module = make_module(FakeContext())
    points = [
        {
            "url": "https://app.example.test/api/search",
            "method": "GET",
            "param": "q",
            "input_location": "query",
        },
        {
            "url": "https://app.example.test/api/search",
            "method": "GET",
            "param": "access_token",
            "input_location": "query",
        },
        {
            "url": "https://app.example.test/api/account/update",
            "method": "POST",
            "param": "display_name",
            "input_location": "body",
            "context": {"read_only": True},
        },
        {
            "url": "https://app.example.test/api/payments/preview",
            "method": "GET",
            "param": "q",
            "input_location": "query",
        },
    ]
    plan = {
        "status": "ready",
        "tasks": [{
            "id": "search-plan",
            "target_locator": "https://app.example.test/api/search",
            "method": "GET",
            "decision": "read_only_candidate",
            "execution_performed": False,
            "priority_score": 95,
            "family": "api_input_contract_review",
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }],
    }

    ordered, metrics = module._prioritize_points_with_plan(points, plan, {})

    assert sum(bool(item.get("_adaptive_test_plan")) for item in ordered) == 1
    assert next(item for item in ordered if item["param"] == "q")["_adaptive_test_plan"]["task_ids"] == ["search-plan"]
    assert not any(item.get("_adaptive_test_plan") for item in ordered if item["param"] == "access_token")
    assert metrics["planned_points_matched"] == 1

def test_asset_task_ledger_tracks_real_assessment_and_hashed_input_identity():
    task = {
        "id": "task-clean",
        "family": "api_input_contract_review",
        "target_asset_key": "asset-1",
        "target_fingerprint": "asset-fingerprint",
        "target_locator": "https://app.example.test/catalog",
        "decision": "read_only_candidate",
        "execution_performed": False,
        "priority_score": 78,
        "candidate_modules": ["AdaptiveBehaviorModule"],
    }
    point = {
        "url": "https://app.example.test/catalog?q=private-value",
        "method": "GET",
        "param": "q",
        "input_location": "query",
        "_adaptive_test_plan": {
            "task_ids": ["task-clean"],
            "families": ["api_input_contract_review"],
            "priority_score": 78,
        },
    }
    ledger = AdaptiveBehaviorModule._build_task_execution_ledger(
        {"status": "ready", "tasks": [task]}, [point], [point]
    )
    fingerprint = AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
    assert ledger["task-clean"]["result_state"] == "queued"
    assert ledger["task-clean"]["matched_points"] == 1

    AdaptiveBehaviorModule._record_task_execution(
        ledger,
        ["task-clean"],
        "assessed_no_anomaly",
        requests_sent=7,
        tested=True,
        point_fingerprint=fingerprint,
    )
    result = AdaptiveBehaviorModule._finalize_task_execution_ledger(ledger)[0]

    assert result["result_state"] == "assessed_no_anomaly"
    assert result["tested_points"] == 1
    assert result["selected_points"] == 1
    assert result["requests_sent"] == 7
    assert result["evidence_fingerprint"]
    assert "private-value" not in repr(result)
    assert "'q'" not in repr(result)


def test_asset_task_ledger_does_not_call_unmatched_or_inconclusive_assets_clean():
    task = {
        "id": "task-no-input",
        "family": "endpoint_surface_review",
        "target_asset_key": "asset-2",
        "target_fingerprint": "asset-fingerprint-2",
        "target_locator": "https://app.example.test/catalog",
        "decision": "read_only_candidate",
        "execution_performed": False,
        "priority_score": 30,
        "candidate_modules": ["AdaptiveBehaviorModule"],
    }
    ledger = AdaptiveBehaviorModule._build_task_execution_ledger(
        {"status": "ready", "tasks": [task]}, [], []
    )
    unmatched = AdaptiveBehaviorModule._finalize_task_execution_ledger(ledger)[0]
    assert unmatched["result_state"] == "no_matching_input"
    assert unmatched["tested_points"] == 0

    point = {
        "url": "https://app.example.test/catalog?q=x",
        "method": "GET",
        "param": "q",
        "_adaptive_test_plan": {"task_ids": ["task-no-input"]},
    }
    ledger = AdaptiveBehaviorModule._build_task_execution_ledger(
        {"status": "ready", "tasks": [task]}, [point], [point]
    )
    AdaptiveBehaviorModule._record_task_execution(
        ledger, ["task-no-input"], "baseline_unstable", requests_sent=2, tested=False
    )
    inconclusive = AdaptiveBehaviorModule._finalize_task_execution_ledger(ledger)[0]
    assert inconclusive["result_state"] == "inconclusive"
    assert inconclusive["tested_points"] == 0

def test_partial_probe_failures_are_not_persisted_as_clean_task_results():
    context = FakeContext(behavior="one_probe_failure")
    context.shared["adaptive_test_plan"] = {
        "status": "ready",
        "tasks": [{
            "id": "task-search",
            "family": "endpoint_surface_review",
            "target_asset_key": "asset-search",
            "target_fingerprint": "search-fingerprint",
            "target_locator": "https://app.example.test/search",
            "method": "GET",
            "decision": "read_only_candidate",
            "execution_performed": False,
            "priority_score": 55,
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }],
    }

    make_module(context).run()

    ledger = context.shared["adaptive_task_execution_ledger"]
    assert len(ledger) == 1
    assert ledger[0]["result_state"] == "partially_assessed"
    assert ledger[0]["tested_points"] == 1
    assert ledger[0]["requests_sent"] >= 3
    assert context.shared["adaptive_behavior_summary"]["adaptive_tasks_clean"] == 0

def test_recently_clean_task_is_removed_from_the_real_execution_queue():
    context = FakeContext()
    context.shared["adaptive_test_plan"] = {
        "status": "ready",
        "summary": {"deferred_known_clean": 1},
        "tasks": [{
            "id": "task-search-clean",
            "family": "endpoint_surface_review",
            "target_asset_key": "asset-search",
            "target_fingerprint": "search-fingerprint",
            "target_locator": "https://app.example.test/search",
            "method": "GET",
            "decision": "deferred_known_clean",
            "execution_performed": False,
            "priority_score": 55,
            "candidate_modules": ["AdaptiveBehaviorModule"],
        }],
    }

    make_module(context).run()

    summary = context.shared["adaptive_behavior_summary"]
    assert summary["input_points_found"] == 1
    assert summary["adaptive_tasks_deferred"] == 1
    assert summary["deferred_points_skipped"] == 1
    assert summary["requests_sent"] == 0
    assert context.calls == []
    assert context.shared["adaptive_task_execution_ledger"] == []


def test_eligible_task_on_same_point_overrides_another_tasks_clean_deferral():
    module = make_module(FakeContext())
    point = {
        "url": "https://app.example.test/search?q=base",
        "method": "GET",
        "param": "q",
        "input_location": "query",
    }
    plan = {
        "status": "ready",
        "tasks": [
            {
                "id": "clean-task",
                "target_locator": "https://app.example.test/search",
                "method": "GET",
                "decision": "deferred_known_clean",
                "execution_performed": False,
                "priority_score": 65,
                "candidate_modules": ["AdaptiveBehaviorModule"],
            },
            {
                "id": "due-task",
                "target_locator": "https://app.example.test/search",
                "method": "GET",
                "decision": "read_only_candidate",
                "execution_performed": False,
                "priority_score": 72,
                "candidate_modules": ["AdaptiveBehaviorModule"],
            },
        ],
    }

    ordered, metrics = module._prioritize_points_with_plan([point], plan, {})

    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["due-task"]
    assert "_adaptive_test_deferred" not in ordered[0]
    assert metrics["deferred_points_skipped"] == 0



def test_graphql_operation_metadata_with_operation_name_is_parsed_safely():
    from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule

    point = {
        "url": "https://app.example.test/graphql",
        "method": "POST",
        "param": "query",
        "context": {"operation_type": "mutation DeleteUser"},
    }
    assert not AdaptiveBehaviorModule._is_read_only_post(point)

    point["context"]["operation_type"] = "subscription WatchPayments"
    assert not AdaptiveBehaviorModule._is_read_only_post(point)

    point["context"]["operation_type"] = "query SearchUsers"
    assert AdaptiveBehaviorModule._is_read_only_post(point)
