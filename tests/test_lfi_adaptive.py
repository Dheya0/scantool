"""Tests for operator-canary-only LFI validation."""

import logging

from scanner.modules.LFIModule import LFIModule


class FakeResponse:
    status_code = 200

    def __init__(self, text):
        self.text = text
        self.headers = {}


class FakeContext:
    def __init__(self, options):
        self.options = options
        self.remaining_scan_seconds = 120
        self.shared = {}
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module(context):
    module = LFIModule.__new__(LFIModule)
    module.context = context
    module.logger = logging.getLogger("lfi-adaptive-test")
    module._collect_injection_points = lambda: [{
        "url": "https://app.example.test/document/preview",
        "method": "get",
        "param": "file_path",
        "input_location": "query",
        "context": {"params": {"file_path": ["home"]}},
    }]
    module._baseline_value = lambda _point: "home"
    return module


def test_lfi_requires_operator_canary_before_sending_file_path():
    context = FakeContext({})
    module = _module(context)
    sent = []
    module._send_payload = lambda point, value: (
        sent.append(value) or (FakeResponse("ordinary page"), point["url"])
    )

    module._run_operator_canary_assessment()

    assert sent == []
    assert context.shared["lfi_adaptive_summary"]["operator_canary_configured"] is False
    assert context.shared["lfi_input_inventory"][0]["candidate_only"] is True
    assert context.findings == []


def test_lfi_confirms_only_the_operator_canary_marker():
    context = FakeContext({
        "lfi_canary_path": "/var/tmp/esscan-canary.txt",
        "lfi_canary_marker": "ESSCAN_MARKER_91A7",
    })
    module = _module(context)

    def fake_send(_point, value):
        if value == "home":
            return FakeResponse("ordinary page"), "https://app.example.test/document/preview"
        return FakeResponse("canary content ESSCAN_MARKER_91A7"), "https://app.example.test/document/preview"

    module._send_payload = fake_send
    module._run_operator_canary_assessment()

    assert context.shared["lfi_adaptive_summary"]["lfi_confirmed"] == 1
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["cwe"] == "CWE-98"
    assert finding["evidence"]["arbitrary_system_file_access_attempted"] is False
    assert finding["evidence"]["canary_marker_observed"] is True


def test_lfi_canary_path_rejects_traversal_sequences():
    assert LFIModule._valid_operator_canary_path("/var/tmp/esscan.txt")
    assert LFIModule._valid_operator_canary_path(r"C:\temp\esscan.txt")
    assert not LFIModule._valid_operator_canary_path("../../etc/passwd")
    assert not LFIModule._valid_operator_canary_path("")
