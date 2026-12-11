"""Runtime diagnostics must never persist secrets copied from exceptions."""

import json
import logging
import threading

import scanner.scanner_core as scanner_core
from scanner.scanner_core import EthicalSecurityScannerV7


def test_module_failure_redacts_secrets_before_report_and_logs(monkeypatch):
    monkeypatch.setattr(scanner_core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.context = object()
    engine.logger = logging.getLogger("runtime-error-redaction-test")
    engine.scan_id = "runtime-redaction-test"
    engine.vulnerability_lock = threading.Lock()
    engine._module_lock = threading.Lock()
    engine._module_states = {}
    engine._module_state_details = {}
    engine._module_total = 1
    engine._module_failures = []
    engine.results = {"scan_stats": {}}
    engine._check_if_aborted = lambda: False

    diagnostic = (
        "Authorization: Bearer bearer-secret-123456\n"
        "Cookie: sessionid=private-session-value; csrf=private-csrf-value\n"
        "Request failed at https://tester:private-pass@example.test/api"
        "?access_token=query-secret&api-key=query-key "
        '{"client_secret":"json-client-secret"}'
    )

    class FailingModule:
        def __init__(self, context):
            self.context = context

        def run(self):
            raise RuntimeError(diagnostic)

    outcome = engine._execute_module(FailingModule)
    persisted = json.dumps({
        "runtime_errors": engine.results["scan_stats"]["runtime_errors"],
        "module_failures": engine._module_failures,
        "module_state_details": engine._module_state_details,
    })

    assert outcome == "failed"
    assert engine.results["scan_stats"]["errors_encountered"] == 1
    for secret in (
        "bearer-secret-123456",
        "private-session-value",
        "private-csrf-value",
        "tester:private-pass",
        "private-pass",
        "query-secret",
        "query-key",
        "json-client-secret",
    ):
        assert secret not in persisted
    assert "[REDACTED]" in persisted
    assert engine._module_failures[0]["module"] == "FailingModule"
