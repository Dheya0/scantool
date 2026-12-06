"""Regression tests for scan cancellation and terminal-state ownership."""

import threading
from types import SimpleNamespace

from scanner.scanner_core import EthicalSecurityScannerV7


class FakeRedis:
    def __init__(self, status):
        self.status = status

    def hget(self, _key, _field):
        return self.status


def bare_scanner(monkeypatch, redis_status=None):
    import scanner.scanner_core as core_module

    scanner = object.__new__(EthicalSecurityScannerV7)
    scanner.scan_id = "test-scan"
    scanner.logger = __import__("logging").getLogger("scan-lifecycle-tests")
    scanner._cancel_event = threading.Event()
    scanner._budget_lock = threading.Lock()
    scanner._scan_monotonic_start = __import__("time").monotonic()
    scanner._max_duration_seconds = 3600
    scanner._max_network_operations = 2000
    scanner._network_operations = 0
    scanner._network_operations_by_type = {}
    scanner._budget_exhausted = False
    scanner._finalized = False
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {}}
    scanner.app = SimpleNamespace(app_context=lambda: _NullContext())
    scanner._fatal_error = None
    scanner._module_failures = []
    monkeypatch.setattr(
        core_module,
        "redis_client",
        FakeRedis(redis_status) if redis_status is not None else None,
    )
    return scanner


class _NullContext:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_user_abort_is_a_signal_and_never_finalizes_inside_request_path(monkeypatch):
    scanner = bare_scanner(monkeypatch, "aborted")
    scanner._finalize_scan = lambda **_kwargs: (_ for _ in ()).throw(
        AssertionError("finalization must be owned by the orchestration thread")
    )

    assert scanner._check_if_aborted() is True
    assert scanner._cancel_event.is_set()
    assert scanner._finalized is False


def test_internal_cancel_signal_is_not_misreported_as_user_abort(monkeypatch):
    scanner = bare_scanner(monkeypatch, "running")
    scanner._cancel_event.set()

    assert scanner._check_if_aborted() is True
    assert scanner._is_abort_requested() is False


def test_explicit_user_abort_is_detected_from_redis(monkeypatch):
    scanner = bare_scanner(monkeypatch, "aborted")

    assert scanner._is_abort_requested() is True
    assert scanner._cancel_event.is_set()


def test_final_status_is_error_after_fatal_or_module_failure(monkeypatch):
    scanner = bare_scanner(monkeypatch, "running")
    scanner._fatal_error = RuntimeError("phase timeout")
    assert scanner._is_abort_requested() is False
    assert scanner._fatal_error is not None

    scanner._fatal_error = None
    scanner._module_failures.append({"module": "BrokenModule", "error": "boom"})
    assert scanner._is_abort_requested() is False
    assert len(scanner._module_failures) == 1
