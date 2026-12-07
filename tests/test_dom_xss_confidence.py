"""Tests for confidence-calibrated static DOM XSS findings."""

from scanner.modules.DOMXSSModule import DOMXSSModule


class FakeContext:
    def __init__(self):
        self.findings = []

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_static_source_sink_proximity_is_not_reported_as_confirmed_execution():
    module = DOMXSSModule.__new__(DOMXSSModule)
    module.context = FakeContext()

    module._report(
        "https://app.example.test/assets/app.js",
        "innerHTML",
        "location.hash",
        "target.innerHTML = location.hash",
        line_no=42,
    )

    finding = module.context.findings[0]
    assert finding["severity"] == "Info"
    assert finding["confidence"] == 0.40
    assert finding["evidence"]["candidate_only"] is True
    assert finding["evidence"]["runtime_dataflow_confirmed"] is False
    assert finding["evidence"]["script_execution_attempted"] is False
