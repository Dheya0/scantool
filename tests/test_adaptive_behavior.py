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


def test_generates_type_and_shape_derived_probes_without_payload_corpus():
    assert AdaptiveBehaviorModule._generate_probes("abc-12") == [
        ("shape_preserving_substitution", "xxx-77"),
        ("empty_boundary", ""),
    ]
    assert AdaptiveBehaviorModule._generate_probes(12) == [
        ("numeric_neighbor", 13),
        ("numeric_boundary", 0),
    ]
    assert AdaptiveBehaviorModule._generate_probes(True) == [
        ("type_preserving_toggle", False),
    ]


def test_detects_unclassified_behavior_from_differential_response():
    context = FakeContext(behavior="unknown_change")
    make_module(context).run()

    assert context.shared["adaptive_behavior_summary"]["candidate_count"] == 1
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

    enabled = FakeContext(options={"behavioral_allow_stateful_methods": True})
    enabled.shared["urls_found"] = set()
    enabled.shared["forms_found"] = context.shared["forms_found"]
    make_module(enabled).run()
    assert enabled.calls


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
