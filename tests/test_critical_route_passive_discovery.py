"""Integration-level tests for the central passive-discovery request gate."""

import logging
import threading

import scanner.scanner_core as scanner_core
from scanner.scanner_core import EthicalSecurityScannerV7


def _scanner(monkeypatch, options):
    monkeypatch.setattr(scanner_core, "redis_client", None)
    instance = object.__new__(EthicalSecurityScannerV7)
    instance.options = {"assessment_mode": "adaptive", **options}
    instance.vulnerability_lock = threading.Lock()
    instance.results = {"scan_stats": {"requests_blocked": 0}}
    instance.scan_id = "policy-test-scan"
    instance.logger = logging.getLogger("critical-route-passive-discovery-test")
    return instance


def test_central_gate_allows_bodyless_get_observation_but_not_active_critical_route_probe(monkeypatch):
    scanner = _scanner(monkeypatch, {"authorization": True})
    target = "https://app.example.test/admin/users"

    assert scanner._safe_request_permitted(
        "GET", target, {}, passive_discovery=True
    ) is True
    assert scanner._safe_request_permitted(
        "GET", target, {}, passive_discovery=False
    ) is False
    assert scanner.results["scan_stats"]["critical_route_policy_blocks"] == 1


def test_central_gate_does_not_allow_passive_state_changes_or_sensitive_query_values(monkeypatch):
    scanner = _scanner(monkeypatch, {"authorization": True})

    assert scanner._safe_request_permitted(
        "GET", "https://app.example.test/admin/users/delete", {},
        passive_discovery=True,
    ) is False
    assert scanner._safe_request_permitted(
        "GET", "https://app.example.test/admin/users?access_token=private", {},
        passive_discovery=True,
    ) is False
    assert scanner._safe_request_permitted(
        "POST", "https://app.example.test/admin/users", {},
        passive_discovery=True,
    ) is False
