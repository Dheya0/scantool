"""Per-scan network-operation and wall-clock resource-budget regressions."""

import logging
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import scanner.scanner_core as core_module
from scanner.scanner_core import EthicalSecurityScannerV7
import scanner.utils as utils


def bare_budget_scanner(monkeypatch, *, max_operations=2, max_duration=60, elapsed=0):
    monkeypatch.setattr(core_module, "redis_client", None)
    scanner = object.__new__(EthicalSecurityScannerV7)
    scanner.scan_id = "budget-test"
    scanner.logger = logging.getLogger("resource-budget-tests")
    scanner.options = {"timeout": 20}
    scanner._budget_lock = threading.Lock()
    scanner._cancel_event = threading.Event()
    scanner._scan_monotonic_start = time.monotonic() - elapsed
    scanner._max_network_operations = max_operations
    scanner._max_duration_seconds = max_duration
    scanner._network_operations = 0
    scanner._network_operations_by_type = {}
    scanner._network_rate_per_second = 5.0
    scanner._network_rate_burst = 10
    scanner._network_rate_keys = (
        "scanner:rate:tenant:test-tenant",
        "scanner:rate:target:test-target",
        "scanner:rate:scan:budget-test",
    )
    scanner._local_rate_tokens = 10.0
    scanner._local_rate_updated = time.monotonic()
    scanner._rate_limit_waits = 0
    scanner._budget_exhausted = False
    scanner._fatal_error = None
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"scan_stats": {
        "requests_made": 0,
        "requests_blocked": 0,
        "errors_encountered": 0,
    }}
    return scanner


def test_network_budget_allows_exact_limit_then_stops_all_new_operations(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=2)

    assert scanner.consume_network_operation("http") is True
    assert scanner.consume_network_operation("crawler_http") is True
    assert scanner.consume_network_operation("port_scan_tcp") is False

    assert scanner._network_operations == 2
    assert scanner.results["scan_stats"]["network_operations"] == 2
    assert scanner.results["scan_stats"]["network_operations_by_type"] == {
        "http": 1,
        "crawler_http": 1,
    }
    assert scanner.results["scan_stats"]["resource_budget_exhausted"] == "network_operations"
    assert scanner._cancel_event.is_set()
    assert isinstance(scanner._fatal_error, RuntimeError)


def test_duration_budget_stops_before_any_new_network_operation(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=100, max_duration=60, elapsed=61)

    assert scanner.consume_network_operation("http") is False
    assert scanner._network_operations == 0
    assert scanner.results["scan_stats"]["resource_budget_exhausted"] == "wall_clock"
    assert scanner._cancel_event.is_set()
    assert isinstance(scanner._fatal_error, TimeoutError)


def test_wall_clock_remaining_time_never_becomes_negative(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_duration=60, elapsed=90)

    assert scanner.remaining_scan_seconds() == 0.0
    assert scanner._check_resource_time_budget() is True


def test_client_resource_budgets_cannot_exceed_operator_hard_caps(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    monkeypatch.setenv("SCAN_HARD_MAX_NETWORK_OPERATIONS", "150")
    monkeypatch.setenv("SCAN_HARD_MAX_DURATION_SECONDS", "180")

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "max_network_operations": "999999",
        "max_duration_seconds": "999999",
    })

    assert options["max_network_operations"] == 150
    assert options["max_duration_seconds"] == 180


def test_default_resource_budgets_are_also_bounded_by_hard_caps(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    monkeypatch.setenv("SCAN_HARD_MAX_NETWORK_OPERATIONS", "120")
    monkeypatch.setenv("SCAN_HARD_MAX_DURATION_SECONDS", "120")

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
    })

    assert options["max_network_operations"] == 120
    assert options["max_duration_seconds"] == 120


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_network_operations", "not-a-number"),
        ("max_duration_seconds", "never-ending"),
    ],
)
def test_invalid_resource_budget_values_are_rejected(monkeypatch, field, value):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    form = {
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        field: value,
    }

    with pytest.raises(ValueError, match="Resource budgets"):
        utils.validate_scan_options(form)


def test_central_http_request_consumes_budget_before_socket_attempt(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=1)
    scanner.options = {"timeout": 20}
    scanner._is_abort_requested = lambda: False
    response = SimpleNamespace(status_code=200)
    scanner.session = SimpleNamespace(request=Mock(return_value=response))
    scanner.passive_instances = []
    scanner._observe_response = lambda _response: None

    returned = scanner.make_request("GET", "https://authorized.example.test/")

    assert returned is response
    scanner.session.request.assert_called_once()
    assert scanner._network_operations == 1
    assert scanner.results["scan_stats"]["requests_made"] == 1


def test_central_http_request_is_not_sent_after_budget_is_exhausted(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=0)
    scanner.options = {"timeout": 20}
    scanner._is_abort_requested = lambda: False
    scanner.session = SimpleNamespace(request=Mock())
    scanner.passive_instances = []
    scanner._observe_response = lambda _response: None

    returned = scanner.make_request("GET", "https://authorized.example.test/")

    assert returned is None
    scanner.session.request.assert_not_called()
    assert scanner._network_operations == 0
    assert scanner.results["scan_stats"].get("requests_made", 0) == 0


def test_http_connect_and_read_timeouts_are_clamped_to_remaining_budget(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_duration=60)
    monkeypatch.setattr(scanner, "remaining_scan_seconds", lambda: 1.25)

    assert scanner._bounded_http_timeout((5, 20)) == (1.25, 1.25)
    assert scanner._bounded_http_timeout(30) == (1.25, 1.25)


def test_core_redirect_callback_counts_followed_http_request(monkeypatch):
    from scanner.scanner_core import _ScopedSession

    scanner = bare_budget_scanner(monkeypatch, max_operations=2)
    session = _ScopedSession(
        lambda _url: True,
        scanner.consume_http_redirect,
        scanner._record_blocked_redirect,
    )
    response = __import__("requests").Response()
    response.status_code = 302
    response.headers["Location"] = "/next"
    response.url = "https://authorized.example.test/start"
    response.request = __import__("requests").Request("GET", response.url).prepare()

    assert session.get_redirect_target(response) == "/next"
    assert scanner._network_operations == 1
    assert scanner.results["scan_stats"]["requests_made"] == 1


def test_core_redirect_callback_counts_out_of_scope_redirect_as_blocked(monkeypatch):
    from scanner.scanner_core import _ScopedSession

    scanner = bare_budget_scanner(monkeypatch, max_operations=2)
    session = _ScopedSession(
        lambda _url: False,
        scanner.consume_http_redirect,
        scanner._record_blocked_redirect,
    )
    response = __import__("requests").Response()
    response.status_code = 302
    response.headers["Location"] = "https://outside.example.test/"
    response.url = "https://authorized.example.test/start"
    response.request = __import__("requests").Request("GET", response.url).prepare()

    assert session.get_redirect_target(response) is None
    assert scanner._network_operations == 0
    assert scanner.results["scan_stats"]["requests_blocked"] == 1
