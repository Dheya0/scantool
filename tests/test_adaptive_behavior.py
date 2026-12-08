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

def test_post_route_name_alone_does_not_authorize_behavioral_probes():
    context = FakeContext()
    context.shared["urls_found"] = set()
    context.shared["forms_found"] = [{
        "url": "https://app.example.test/api/search",
        "method": "post",
        "inputs": [{"name": "q", "in": "body", "value": "alice"}],
    }]

    make_module(context).run()

    assert context.calls == []
    assert context.shared["adaptive_behavior_summary"]["skipped_stateful"] == 1


def test_post_requires_explicit_read_only_contract_and_rejects_mutations():
    assert AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/search",
        "method": "post",
        "context": {"read_only": True},
    })
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/api/search",
        "method": "post",
        "context": {},
    })
    assert not AdaptiveBehaviorModule._is_read_only_post({
        "url": "https://app.example.test/graphql",
        "method": "post",
        "context": {"operation_type": "mutation", "read_only": True},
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
