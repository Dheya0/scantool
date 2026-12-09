"""Tests for schema-aware NoSQL input type differential checks."""

import logging

from scanner.modules.NoSQLInjectionModule import NoSQLInjectionModule


class FakeResponse:
    def __init__(self, text, status=200, content_type="application/json"):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": content_type}


class FakeContext:
    def __init__(self):
        self.remaining_scan_seconds = 300
        self.shared = {}
        self.options = {}
        self.findings = []
        self.calls = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        body = kwargs.get("json", {})
        value = body.get("filter")
        if isinstance(value, (dict, list)):
            return FakeResponse("MongoError: invalid filter shape")
        return FakeResponse('{"ok":true}')


def test_adaptive_nosql_uses_typed_canaries_without_operator_injection():
    context = FakeContext()
    module = NoSQLInjectionModule.__new__(NoSQLInjectionModule)
    module.context = context
    module.logger = logging.getLogger("nosql-adaptive-test")
    point = {
        "url": "https://app.example.test/api/search",
        "method": "post",
        "param": "filter",
        "input_location": "body",
        "body_kind": "json",
        "context": {
            "body_template": {"filter": "all"},
            "json_path": ["filter"],
            "body_content_type": "application/json",
        },
    }
    module._collect_injection_points = lambda: [point]
    module._baseline_value = lambda _point: "all"
    module._send_payload = lambda _point, _value: (
        FakeResponse('{"ok":true}'), point["url"]
    )

    module._run_adaptive_type_checks()

    summary = context.shared["nosql_adaptive_summary"]
    assert summary["points_tested"] == 1
    assert summary["structured_values_tested"] >= 1
    assert summary["parser_differential_candidates"] == 1
    assert summary["operator_injection_attempted"] is False
    assert summary["data_extraction_attempted"] is False
    assert context.findings
    assert context.findings[0]["name"] == "NoSQL Query Parser Differential Candidate"
    assert all(call[0] == "post" for call in context.calls)
    assert all(call[2]["assessment_read_only"] is True for call in context.calls)
