"""Tests for harmless command-execution output canaries."""

import logging
import re

from scanner.modules.CommandInjectionModule import CommandInjectionModule


class FakeResponse:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status
        self.headers = {}


class FakeContext:
    def __init__(self):
        self.options = {}
        self.remaining_scan_seconds = 300
        self.shared = {"technologies": {"os_type": "linux"}}
        self.findings = []
        self.probes = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_command_injection_uses_only_inert_baseline_and_echo_printf_canaries():
    context = FakeContext()
    module = CommandInjectionModule.__new__(CommandInjectionModule)
    module.context = context
    module.logger = logging.getLogger("command-injection-safe-test")
    module._collect_injection_points = lambda: [{
        "url": "https://app.example.test/diagnostic",
        "method": "get",
        "param": "command",
        "input_location": "query",
        "context": {"params": {"command": ["dangerous-captured-value"]}},
    }]
    module._baseline_value = lambda _point: "dangerous-captured-value"

    def fake_send(_point, value):
        context.probes.append(value)
        if value == "esscan":
            return FakeResponse("baseline response"), "https://app.example.test/diagnostic"
        marker = re.search(r"ESSCAN[a-f0-9]{12}", value)
        if marker:
            return FakeResponse(marker.group(0)), "https://app.example.test/diagnostic"
        return FakeResponse("no output"), "https://app.example.test/diagnostic"

    module._send_payload = fake_send
    module._inventory_execution_inputs()

    summary = context.shared["command_execution_input_inventory"]["summary"]
    assert summary["execution_confirmed"] == 1
    assert summary["destructive_commands_sent"] is False
    assert summary["time_delay_probes_sent"] is False
    assert len(context.findings) == 1
    assert context.findings[0]["name"] == (
        "OS Command Injection (Harmless Output Canaries Confirmed)"
    )
    assert context.probes[0] == "esscan"
    assert all("dangerous-captured-value" not in value for value in context.probes)
    assert all("printf" in value for value in context.probes[1:])
