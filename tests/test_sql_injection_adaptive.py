"""Regression tests for adaptive, read-only SQL predicate verification."""

import logging
import re

from scanner.modules.SQLInjectionModuleV5 import SQLInjectionModuleV5
from scanner.finding_quality import assess_evidence


class FakeResponse:
    def __init__(self, text, status=200, content_type="text/html"):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": content_type}


class FakeContext:
    def __init__(self):
        self.findings = []

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module():
    module = SQLInjectionModuleV5.__new__(SQLInjectionModuleV5)
    module.context = FakeContext()
    module.logger = logging.getLogger("adaptive-sqli-test")
    return module


def test_boolean_predicates_are_synthesized_from_observed_value_shape():
    true_value, false_value, kind = SQLInjectionModuleV5._synthesize_boolean_pair(
        "17", nonce="0000002a"
    )
    assert kind == "numeric_boolean_pair"
    assert true_value == "17 AND 42=42"
    assert false_value == "17 AND 42=43"

    true_value, false_value, kind = SQLInjectionModuleV5._synthesize_boolean_pair(
        "alice", nonce="a1b2c3d4"
    )
    assert kind == "string_boolean_pair"
    assert true_value.startswith("alice' AND ")
    assert true_value != false_value
    assert "='a1b2c3d4" in true_value
    assert "='a1b2c3d4x" in false_value


def test_boolean_pair_requires_baseline_similarity_and_repeatable_false_branch():
    module = _module()
    point = {
        "url": "https://app.example.test/search",
        "method": "GET",
        "param": "q",
        "input_location": "query",
    }
    baseline = FakeResponse("matching record: 123")
    sent = []

    def send(_point, value):
        sent.append(value)
        if value == "alice' AND 'a1b2c3d4'='a1b2c3d4":
            return FakeResponse("matching record: 123"), point["url"]
        if value == "alice' AND 'a1b2c3d4'='a1b2c3d4x":
            return FakeResponse("no matching records"), point["url"]
        return FakeResponse("unexpected"), point["url"]

    module._send_payload = send
    # Deterministic nonce keeps this test focused on differential reasoning.
    module._synthesize_boolean_pair = lambda _value: (
        "alice' AND 'a1b2c3d4'='a1b2c3d4",
        "alice' AND 'a1b2c3d4'='a1b2c3d4x",
        "string_boolean_pair",
    )

    detected = module._test_adaptive_boolean_pair(point, "alice", baseline)

    assert detected is True
    assert len(sent) == 4
    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["cwe"] == "CWE-89"
    assert finding["severity"] == "Medium"
    assert finding["evidence"]["candidate_only"] is True
    assert finding["evidence"]["security_vulnerability_confirmed"] is False
    assert finding["evidence"]["data_extraction_attempted"] is False
    assert finding["evidence"]["time_delay_attempted"] is False
    assert finding["evidence"]["state_change_attempted"] is False
    assert assess_evidence(finding["evidence"])["level"] == "differential_response"


def test_boolean_pair_rejects_unstable_or_non_differential_responses():
    module = _module()
    point = {
        "url": "https://app.example.test/search",
        "method": "GET",
        "param": "q",
        "input_location": "query",
    }
    module._synthesize_boolean_pair = lambda _value: (
        "same true", "same false", "string_boolean_pair"
    )
    module._send_payload = lambda _point, _value: (
        FakeResponse("same response"), point["url"]
    )

    detected = module._test_adaptive_boolean_pair(
        point, "alice", FakeResponse("same response")
    )

    assert detected is False
    assert module.context.findings == []

def test_error_detection_compares_each_new_signature_against_the_baseline():
    module = _module()
    module.error_patterns = [
        re.compile(r"sqlite", re.IGNORECASE),
        re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    ]
    point = {
        "url": "https://app.example.test/search",
        "method": "get",
        "param": "q",
    }
    module._send_payload = lambda _point, _payload: (
        FakeResponse("You have an error in your SQL syntax", status=500),
        point["url"],
    )

    detected = module._test_error_based(
        point,
        {"value": "'"},
        {"response": FakeResponse("Powered by SQLite documentation")},
    )

    assert detected is True
    assert len(module.context.findings) == 1
    evidence = module.context.findings[0]["evidence"]
    assert evidence["differential_error_observed"] is True
    assert evidence["baseline_had_other_error_signature"] is True
    assert evidence["new_error_signatures"] == [
        r"you have an error in your sql syntax"
    ]


def test_error_detection_does_not_report_a_signature_already_present_in_baseline():
    module = _module()
    module.error_patterns = [
        re.compile(r"sqlite", re.IGNORECASE),
        re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    ]
    point = {
        "url": "https://app.example.test/search",
        "method": "get",
        "param": "q",
    }
    module._send_payload = lambda _point, _payload: (
        FakeResponse("You have an error in your SQL syntax", status=500),
        point["url"],
    )

    detected = module._test_error_based(
        point,
        {"value": "'"},
        {
            "response": FakeResponse(
                "You have an error in your SQL syntax on the landing page"
            )
        },
    )

    assert detected is False
    assert module.context.findings == []



def test_boolean_pair_response_normalization_removes_reflected_payloads():
    payload = "alice' AND 'abc'='abc"
    response = FakeResponse(f"<p>Query: {payload}</p>")
    profile = SQLInjectionModuleV5._response_profile_for_boolean_pair(
        response, (payload,), "alice"
    )
    assert "alice" not in profile["body"]
    assert "AND" not in profile["body"]
