"""Tests for OAST-only external entity confirmation."""

import logging
import re

from scanner.modules.XXEModule import XXEModule


class FakeManager:
    enabled = True

    def __init__(self):
        self.generated = []
        self.checked = []

    def generate_payload_url(self, prefix, param):
        self.generated.append((prefix, param))
        return "xxe-unique-id", "unique.oast.example"

    def check_interaction(self, interaction_id):
        self.checked.append(interaction_id)
        return interaction_id == "xxe-unique-id"


class FakeContext:
    def __init__(self):
        self.remaining_scan_seconds = 120
        self.oob_manager = FakeManager()
        self.shared = {}
        self.findings = []

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_xxe_canary_uses_only_operator_oast_host_and_never_reads_local_files():
    context = FakeContext()
    module = XXEModule.__new__(XXEModule)
    module.context = context
    module.logger = logging.getLogger("xxe-adaptive-test")
    module._collect_xxe_points = lambda: [{
        "url": "https://app.example.test/api/xml/parse",
        "method": "post",
        "param": "xml_body",
        "is_xml": True,
    }]
    sent = []

    def fake_send(point, payload, **kwargs):
        sent.append((point, payload, kwargs))
        return object(), point["url"]

    module._send_xml_payload = fake_send
    module._run_oast_canary_checks()

    assert len(sent) == 1
    point, payload, metadata = sent[0]
    assert "<!DOCTYPE esscan" in payload
    assert 'SYSTEM "https://unique.oast.example/xxe-canary"' in payload
    assert "&esscan;" in payload
    assert "file://" not in payload.lower()
    assert "127.0.0.1" not in payload
    assert metadata["assessment_probe_kind"] == "xxe_oast"
    assert metadata["assessment_oast_host"] == "unique.oast.example"
    assert context.shared["xxe_adaptive_summary"]["external_entity_callbacks_confirmed"] == 1
    assert context.findings[0]["cwe"] == "CWE-611"
    assert context.findings[0]["evidence"]["local_file_access_attempted"] is False
