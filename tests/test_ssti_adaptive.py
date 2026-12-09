"""Regression tests for catalog-free, arithmetic-only SSTI validation."""

import logging
import re

from scanner.modules.SSTIModule import SSTIModule


class FakeResponse:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status
        self.headers = {}


class FakeContext:
    def __init__(self):
        self.options = {}
        self.remaining_scan_seconds = 300
        self.shared = {}
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_math_canaries_are_generated_and_constant_only():
    probes = SSTIModule._generate_math_canaries()
    assert len(probes) == 2
    for expression, expected, kind in probes:
        match = re.fullmatch(r"\{\{(\d+)([+*])(\d+)\}\}", expression)
        assert match
        left, operator, right = int(match.group(1)), match.group(2), int(match.group(3))
        result = left * right if operator == "*" else left + right
        assert str(result) == expected
        assert "os" not in expression.lower()
        assert "subprocess" not in expression.lower()


def test_adaptive_ssti_requires_two_independent_evaluation_proofs():
    context = FakeContext()
    module = SSTIModule.__new__(SSTIModule)
    module.context = context
    module.logger = logging.getLogger("ssti-adaptive-test")
    point = {
        "url": "https://app.example.test/render",
        "method": "get",
        "param": "template",
        "input_location": "query",
        "context": {"params": {"template": ["hello"]}},
    }
    module._collect_injection_points = lambda: [point]
    module._baseline_value = lambda _point: "hello"

    def fake_send(_point, value):
        match = re.fullmatch(r"\{\{(\d+)([+*])(\d+)\}\}", str(value or ""))
        if not match:
            return FakeResponse("baseline hello"), "https://app.example.test/render"
        left, operator, right = int(match.group(1)), match.group(2), int(match.group(3))
        result = left * right if operator == "*" else left + right
        return FakeResponse(f"rendered result: {result}"), "https://app.example.test/render"

    module._send_payload = fake_send
    module._run_adaptive_math_checks()

    assert context.shared["ssti_adaptive_summary"]["evaluations_confirmed"] == 1
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["cwe"] == "CWE-1336"
    assert finding["evidence"]["rce_attempted"] is False
    assert finding["evidence"]["file_access_attempted"] is False
    assert finding["evidence"]["oast_callback_attempted"] is False
