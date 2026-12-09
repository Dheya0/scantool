"""Tests for schema-aware SSRF input discovery and safe OAST gating."""

import logging

from scanner.modules.SSRFModule import SSRFModule


class FakeResponse:
    status_code = 200
    text = "accepted"
    headers = {"Content-Type": "application/json"}


class FakeOAST:
    enabled = True

    def __init__(self):
        self.checked = []

    def generate_payload_url(self, prefix, param):
        return f"id-{param}", "oast.example.test"

    def check_interaction(self, interaction_id):
        self.checked.append(interaction_id)
        return interaction_id.startswith("id-")


class FakeContext:
    def __init__(self):
        self.remaining_scan_seconds = 300
        self.oob_manager = FakeOAST()
        self.shared = {}
        self.findings = []

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module():
    module = SSRFModule.__new__(SSRFModule)
    module.context = FakeContext()
    module.logger = logging.getLogger("ssrf-adaptive-test")
    module._collect_ssrf_points = lambda: [
        {
            "url": "https://app.example.test/api/search-preview",
            "method": "post",
            "param": "source",
            "input_location": "body",
            "context": {"field": {"type": "string", "format": "uri"}},
        },
        {
            "url": "https://app.example.test/api/webhook/notify",
            "method": "post",
            "param": "callback_target",
            "input_location": "body",
            "context": {"field": {"type": "string", "format": "uri"}},
        },
    ]
    module._send_payload = lambda point, value: (
        FakeResponse(), point["url"]
    )
    return module


def test_ssrf_post_canary_requires_read_only_contract():
    module = _module()
    module._inventory_url_inputs()

    inventory = module.context.shared["ssrf_input_inventory"]
    preview = next(item for item in inventory if item["url"].endswith("search-preview"))
    update = next(item for item in inventory if item["url"].endswith("webhook/update"))

    assert preview["oast_probe_sent"] is True
    assert update["oast_probe_sent"] is False
    assert "read-only" in update["skip_reason"]
    assert len(module.context.findings) == 1
    assert module.context.findings[0]["cwe"] == "CWE-918"


def test_ssrf_read_only_route_classifier_rejects_state_changes():
    assert SSRFModule._is_read_only_fetch_route(
        "https://app.example.test/api/fetch-preview"
    )
    assert not SSRFModule._is_read_only_fetch_route(
        "https://app.example.test/api/cart/submit"
    )
    assert not SSRFModule._is_read_only_fetch_route(
        "https://app.example.test/api/webhook/notify"
    )


def test_ssrf_canary_skips_critical_routes_without_separate_approval():
    module = _module()
    points = module._collect_ssrf_points()
    points.append({
        "url": "https://app.example.test/api/payments/refund",
        "method": "get",
        "param": "resource_url",
        "input_location": "query",
        "context": {},
    })
    module._collect_ssrf_points = lambda: points
    module._inventory_url_inputs()

    item = next(
        item for item in module.context.shared["ssrf_input_inventory"]
        if item["url"].endswith("/api/payments/refund")
    )
    assert item["oast_probe_sent"] is False
    assert item["skip_reason"] == "critical_route_requires_separate_operator_approval"
