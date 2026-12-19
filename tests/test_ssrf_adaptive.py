"""Tests for schema-aware SSRF input discovery and safe OAST gating."""

import logging
import time

from scanner.modules.SSRFModule import SSRFModule


class FakeResponse:
    status_code = 200
    text = "accepted"
    headers = {"Content-Type": "application/json"}


class FakeOAST:
    enabled = True

    def __init__(self):
        self.checked = []

    def generate_payload_url(self, prefix, param, base_payload=None):
        host = "oast.example.test"
        if base_payload:
            host = base_payload.replace("{{oob_domain}}", host)
        return f"id-{param}", host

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
    update = next(item for item in inventory if item["url"].endswith("webhook/notify"))

    assert preview["oast_probe_sent"] is True
    assert update["oast_probe_sent"] is False
    assert "read-only" in update["skip_reason"]
    assert len(module.context.findings) == 1
    assert module.context.findings[0]["cwe"] == "CWE-918"


def test_ssrf_oob_probe_is_not_sent_when_oast_client_is_disabled():
    module = _module()

    class DisabledOAST:
        enabled = False

        def generate_payload_url(self, prefix, param, base_payload=None):
            return "oob-disabled", "oob-disabled.invalid"

        def check_interaction(self, interaction_id):
            raise AssertionError("Disabled OAST must never be polled.")

    module.context.oob_manager = DisabledOAST()
    sent_payloads = []

    def record_request(point, payload):
        sent_payloads.append(payload)
        return FakeResponse(), point["url"]

    module._send_payload = record_request
    point = {
        "url": "https://app.example.test/api/search-preview",
        "method": "get",
        "param": "source",
        "input_location": "query",
        "context": {"params": {"source": [""]}},
    }

    module._test_ssrf_on_point(
        point,
        [{"name": "OOB canary", "type": "oob", "value": "http://{{oob_domain}}"}],
    )

    # The single empty-string request is the baseline. No disabled OAST
    # placeholder is ever sent to the target application.
    assert sent_payloads == [""]
    assert module.context.findings == []


def test_confirmed_ssrf_oast_finding_uses_supported_severity_and_claim(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    module = _module()
    module.context.oob_manager = FakeOAST()
    point = {
        "url": "https://app.example.test/api/search-preview",
        "method": "get",
        "param": "source",
        "input_location": "query",
        "context": {"params": {"source": [""]}},
    }

    module._test_ssrf_on_point(
        point,
        [{"name": "OOB canary", "type": "oob", "value": "http://{{oob_domain}}"}],
    )

    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["severity"] == "High"
    assert "controlled OAST host" in finding["description"]
    assert "arbitrary external requests" not in finding["description"]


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
