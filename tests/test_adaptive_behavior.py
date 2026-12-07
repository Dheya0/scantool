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
    assert summary["probes_sent"] >= 4
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "Unclassified Application Behavior Anomaly"
    assert finding["severity"] == "Info"
    assert finding["cwe"] is None
    assert finding["evidence"]["finding_type"] == "unclassified_behavioral_candidate"
    assert "status_transition" in finding["evidence"]["comparison"]["signals"]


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


def test_stateful_methods_are_skipped_unless_explicitly_enabled():
    context = FakeContext()
    context.shared["urls_found"] = set()
    context.shared["forms_found"] = [{
        "url": "https://app.example.test/update",
        "method": "post",
        "inputs": [{"name": "display_name", "in": "body", "value": "alice"}],
    }]

    make_module(context).run()
    assert context.calls == []
    assert context.shared["adaptive_behavior_summary"]["skipped_stateful"] == 1

    # A legacy option must not silently override the non-destructive default.
    enabled = FakeContext(options={"behavioral_allow_stateful_methods": True})
    enabled.shared["urls_found"] = set()
    enabled.shared["forms_found"] = context.shared["forms_found"]
    make_module(enabled).run()
    assert enabled.calls == []
    assert enabled.shared["adaptive_behavior_summary"]["skipped_stateful"] == 1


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
