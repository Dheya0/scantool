"""Per-scan network-operation and wall-clock resource-budget regressions."""

import logging
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import scanner.scanner_core as core_module
from scanner.scanner_core import EthicalSecurityScannerV7
from scanner.resource_monitor import ScanResourceMonitor, _read_process_tree_metrics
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
    scanner._is_abort_requested = lambda: False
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


def test_local_token_bucket_waits_then_replenishes(monkeypatch):
    import scanner.scanner_core as core_module

    scanner = bare_budget_scanner(monkeypatch)
    scanner._network_rate_per_second = 4.0
    scanner._network_rate_burst = 1
    scanner._local_rate_tokens = 1.0
    scanner._local_rate_updated = 0.0

    clock = [0.0]
    monkeypatch.setattr(core_module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(core_module.time, "sleep", lambda value: clock.__setitem__(0, clock[0] + value))

    assert scanner._acquire_network_rate_token() is True
    assert scanner._acquire_network_rate_token() is True
    assert clock[0] >= 0.25
    assert scanner._rate_limit_waits >= 1


def test_rate_limiter_fails_closed_if_redis_is_unavailable(monkeypatch):
    import scanner.scanner_core as core_module

    scanner = bare_budget_scanner(monkeypatch)

    class BrokenRedis:
        def eval(self, *_args):
            raise ConnectionError("redis rate store unavailable")

    monkeypatch.setattr(core_module, "redis_client", BrokenRedis())
    assert scanner._acquire_network_rate_token() is False
    assert scanner._cancel_event.is_set()
    assert "rate limiter unavailable" in str(scanner._fatal_error).lower()


@pytest.mark.skipif(
    not __import__("os").getenv("REDIS_URL"),
    reason="REDIS_URL is required for distributed token-bucket tests",
)
def test_distributed_bucket_is_shared_by_tenant_and_target_across_scans(monkeypatch):
    import os
    import uuid
    import redis
    import scanner.scanner_core as core_module

    connection = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    scan_suffix = uuid.uuid4().hex
    shared_tenant_key = f"scanner:rate:tenant:test-{scan_suffix}"
    shared_target_key = f"scanner:rate:target:test-{scan_suffix}"
    scan_key_a = f"scanner:rate:scan:a-{scan_suffix}"
    scan_key_b = f"scanner:rate:scan:b-{scan_suffix}"

    first = bare_budget_scanner(monkeypatch)
    second = bare_budget_scanner(monkeypatch)
    for scanner, scan_key in ((first, scan_key_a), (second, scan_key_b)):
        scanner._network_rate_per_second = 20.0
        scanner._network_rate_burst = 1
        scanner._network_rate_keys = (shared_tenant_key, shared_target_key, scan_key)
        scanner._check_if_aborted = lambda: False

    monkeypatch.setattr(core_module, "redis_client", connection)
    try:
        assert first._acquire_network_rate_token() is True
        assert second._acquire_network_rate_token() is True
        assert second._rate_limit_waits >= 1
    finally:
        connection.delete(
            shared_tenant_key,
            shared_target_key,
            scan_key_a,
            scan_key_b,
        )
        connection.close()


@pytest.mark.skipif(
    not __import__("os").getenv("REDIS_URL"),
    reason="REDIS_URL is required for distributed token-bucket tests",
)
def test_distributed_buckets_do_not_share_tokens_between_different_tenants_and_targets(monkeypatch):
    import os
    import uuid
    import redis
    import scanner.scanner_core as core_module

    connection = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    suffix = uuid.uuid4().hex
    first = bare_budget_scanner(monkeypatch)
    second = bare_budget_scanner(monkeypatch)

    first_keys = (
        f"scanner:rate:tenant:user-a-{suffix}",
        f"scanner:rate:target:host-a-{suffix}",
        f"scanner:rate:scan:scan-a-{suffix}",
    )
    second_keys = (
        f"scanner:rate:tenant:user-b-{suffix}",
        f"scanner:rate:target:host-b-{suffix}",
        f"scanner:rate:scan:scan-b-{suffix}",
    )
    for scanner, keys in ((first, first_keys), (second, second_keys)):
        scanner._network_rate_per_second = 20.0
        scanner._network_rate_burst = 1
        scanner._network_rate_keys = keys
        scanner._check_if_aborted = lambda: False

    monkeypatch.setattr(core_module, "redis_client", connection)
    try:
        assert first._acquire_network_rate_token() is True
        assert second._acquire_network_rate_token() is True
        assert first._rate_limit_waits == 0
        assert second._rate_limit_waits == 0
    finally:
        connection.delete(*(first_keys + second_keys))
        connection.close()


def test_user_cancellation_blocks_the_next_direct_network_operation(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=100)

    def request_abort():
        scanner._cancel_event.set()
        return True

    scanner._is_abort_requested = request_abort

    assert scanner.consume_network_operation("crawler_http") is False
    assert scanner._cancel_event.is_set()
    assert scanner._network_operations == 0


def test_per_job_cpu_limit_signals_cooperative_scan_stop(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch)
    cpu = [100.0]
    rss = [200 * 1024 * 1024]
    monitor = ScanResourceMonitor(
        scanner,
        max_cpu_seconds=5,
        max_memory_mb=128,
        sample_interval=10,
        cpu_reader=lambda: cpu[0],
        rss_reader=lambda: rss[0],
    )
    monitor.start()

    cpu[0] = 106.0
    try:
        assert monitor.sample(enforce=True) is False
        assert scanner._cancel_event.is_set()
        assert isinstance(scanner._fatal_error, RuntimeError)
        assert scanner.results["scan_stats"]["resource_budget_exhausted"] == "job_cpu_time"
        assert scanner.results["scan_stats"]["job_resource_limit_exceeded"] == "cpu_time"
        assert scanner.results["scan_stats"]["job_cpu_seconds"] >= 6.0
    finally:
        monitor.stop()


def test_per_job_memory_limit_signals_cooperative_scan_stop(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch)
    cpu = [10.0]
    rss = [200 * 1024 * 1024]
    monitor = ScanResourceMonitor(
        scanner,
        max_cpu_seconds=100,
        max_memory_mb=64,
        sample_interval=10,
        cpu_reader=lambda: cpu[0],
        rss_reader=lambda: rss[0],
    )
    monitor.start()

    rss[0] += 80 * 1024 * 1024
    try:
        assert monitor.sample(enforce=True) is False
        assert scanner._cancel_event.is_set()
        assert isinstance(scanner._fatal_error, RuntimeError)
        assert scanner.results["scan_stats"]["resource_budget_exhausted"] == "job_memory"
        assert scanner.results["scan_stats"]["job_resource_limit_exceeded"] == "memory"
        assert scanner.results["scan_stats"]["job_memory_peak_delta_mb"] >= 80
    finally:
        monitor.stop()


def test_per_job_resource_monitor_publishes_cpu_and_incremental_rss_samples(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch)
    cpu = [20.0]
    rss = [256 * 1024 * 1024]
    monitor = ScanResourceMonitor(
        scanner,
        max_cpu_seconds=100,
        max_memory_mb=256,
        sample_interval=10,
        cpu_reader=lambda: cpu[0],
        rss_reader=lambda: rss[0],
    )
    monitor.start()
    cpu[0] = 22.5
    rss[0] += 32 * 1024 * 1024
    try:
        assert monitor.sample(enforce=True) is True
        stats = scanner.results["scan_stats"]
        assert stats["job_cpu_seconds"] == 2.5
        assert stats["job_memory_delta_mb"] == 32.0
        assert stats["job_memory_peak_delta_mb"] == 32.0
        assert stats["max_job_cpu_seconds"] == 100
        assert stats["max_job_memory_mb"] == 256
    finally:
        monitor.stop()


def test_client_cpu_and_memory_budgets_cannot_exceed_operator_hard_caps(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    monkeypatch.setenv("SCAN_HARD_MAX_CPU_SECONDS", "120")
    monkeypatch.setenv("SCAN_HARD_MAX_MEMORY_MB", "128")

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "max_cpu_seconds": "999999",
        "max_memory_mb": "999999",
    })

    assert options["max_cpu_seconds"] == 120
    assert options["max_memory_mb"] == 128


def test_default_cpu_and_memory_budgets_are_bounded_by_hard_caps(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    monkeypatch.setenv("SCAN_HARD_MAX_CPU_SECONDS", "90")
    monkeypatch.setenv("SCAN_HARD_MAX_MEMORY_MB", "128")

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
    })

    assert options["max_cpu_seconds"] == 90
    assert options["max_memory_mb"] == 128


@pytest.mark.parametrize(
    "field,value",
    [("max_cpu_seconds", "no-cpu"), ("max_memory_mb", "no-memory")],
)
def test_invalid_cpu_and_memory_budgets_are_rejected(monkeypatch, field, value):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    with pytest.raises(ValueError, match="CPU and memory"):
        utils.validate_scan_options({
            "target_url": "https://authorized.example.test/",
            "authorization": True,
            field: value,
        })


def test_process_tree_resource_reader_includes_descendants_and_excludes_unrelated_processes(tmp_path):
    import os

    page_size = int(os.sysconf("SC_PAGE_SIZE"))
    clock_ticks = float(os.sysconf("SC_CLK_TCK"))

    def write_proc_stat(pid, comm, parent_pid, user_ticks, system_ticks, rss_pages):
        # /proc/<pid>/stat fields 3..24. The command contains spaces and
        # parentheses to ensure the parser uses the final closing parenthesis.
        fields = (
            ["S", str(parent_pid)]
            + ["0"] * 9
            + [str(user_ticks), str(system_ticks)]
            + ["0"] * 8
            + [str(rss_pages)]
        )
        assert len(fields) == 22
        directory = tmp_path / str(pid)
        directory.mkdir()
        (directory / "stat").write_text(
            f"{pid} ({comm}) " + " ".join(fields),
            encoding="ascii",
        )

    # Root worker -> browser process -> browser renderer grandchild.
    write_proc_stat(100, "rq-worker", 1, 10, 2, 10)
    write_proc_stat(101, "chrome (browser)", 100, 20, 3, 20)
    write_proc_stat(102, "chrome renderer", 101, 30, 4, 30)
    # A sibling worker process must not be charged to this scan.
    write_proc_stat(200, "unrelated-rq-worker", 1, 1000, 1000, 1000)

    cpu_seconds, rss_bytes = _read_process_tree_metrics(
        root_pid=100,
        proc_root=str(tmp_path),
    )

    assert cpu_seconds == pytest.approx(69 / clock_ticks)
    assert rss_bytes == 60 * page_size


def test_streamed_browser_request_can_skip_passive_body_consumers(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=2)
    response = SimpleNamespace(status_code=200)
    request = Mock(return_value=response)
    scanner.session = SimpleNamespace(request=request)
    scanner.passive_instances = []
    scanner._observe_response = Mock()

    result = scanner.make_request(
        "GET",
        "http://authorized.example.test/",
        stream=True,
        observe_passive=False,
    )

    assert result is response
    request.assert_called_once()
    assert request.call_args.kwargs["stream"] is True
    scanner._observe_response.assert_not_called()


def test_normal_request_keeps_passive_response_observation_enabled(monkeypatch):
    scanner = bare_budget_scanner(monkeypatch, max_operations=2)
    response = SimpleNamespace(status_code=200)
    scanner.session = SimpleNamespace(request=Mock(return_value=response))
    scanner.passive_instances = []
    scanner._observe_response = Mock()

    result = scanner.make_request("GET", "http://authorized.example.test/")

    assert result is response
    scanner._observe_response.assert_called_once_with(response)
