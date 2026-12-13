"""Regression tests for the shared ScanContext module boundary."""

from threading import RLock, Thread
from types import SimpleNamespace

from scanner.scan_context import ScanContext


def _context():
    scanner = SimpleNamespace(
        results={"context": {}, "vulnerabilities": []},
        vulnerability_lock=RLock(),
        options={"nested": {"safe": True}},
        redis_client=None,
    )
    return ScanContext(scanner), scanner


def test_context_creates_missing_shared_context_without_key_error():
    scanner = SimpleNamespace(results={"vulnerabilities": []}, options={})
    context = ScanContext(scanner)
    assert context.shared_data == {}
    assert scanner.results["context"] is context.shared_data


def test_options_are_deep_copied_from_active_scan():
    context, scanner = _context()
    options = context.options
    options["nested"]["safe"] = False
    assert scanner.options["nested"]["safe"] is True


def test_snapshot_shared_data_returns_defensive_copy_for_mutable_values():
    context, _ = _context()
    context.set_shared_data("nested", {"items": [1]})
    returned = context.snapshot_shared_data("nested")
    returned["items"].append(2)
    assert context.get_shared_data("nested") == {"items": [1]}


def test_set_shared_data_and_merge_discovery_are_thread_safe_and_deduplicate():
    context, _ = _context()
    threads = [
        Thread(
            target=context.merge_discovery_results,
            kwargs={
                "urls": {f"https://app.example.test/{index % 10}"},
                "forms": [{"action": f"/submit/{index % 10}", "method": "POST"}],
            },
        )
        for index in range(100)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2)
        assert not thread.is_alive()

    urls = context.get_shared_data("urls_found")
    forms = context.get_shared_data("forms_found")
    assert len(urls) == 10
    assert len(forms) == 10


def test_get_redis_client_tolerates_partial_scanner_fixture():
    scanner = SimpleNamespace(results={"context": {}}, options={})
    context = ScanContext(scanner)
    assert context.get_redis_client() is None



def test_get_shared_data_preserves_live_reference_for_existing_modules():
    context, _ = _context()
    original = {"known"}
    context.set_shared_data("urls_found", original)
    shared = context.get_shared_data("urls_found")
    shared.add("discovered-later")
    assert context.get_shared_data("urls_found") == {"known", "discovered-later"}


def test_snapshot_shared_data_is_detached_for_read_only_analysis():
    context, _ = _context()
    context.set_shared_data("nested", {"items": [1]})
    snapshot = context.snapshot_shared_data("nested")
    snapshot["items"].append(2)
    assert context.get_shared_data("nested") == {"items": [1]}


def test_module_scoped_context_keeps_module_identity_separate():
    context, scanner = _context()
    crawler_context = context.for_module("UniversalCrawlerModule")
    graphql_context = context.for_module("GraphQLSecurityModule")

    assert crawler_context.module_name == "UniversalCrawlerModule"
    assert graphql_context.module_name == "GraphQLSecurityModule"
    assert crawler_context.shared_data is graphql_context.shared_data
    assert crawler_context._shared_lock is graphql_context._shared_lock
    assert context.module_name is None



def test_module_context_attaches_module_and_stage_to_request_tracking():
    context, scanner = _context()
    captured = {}

    def make_request(*args, **kwargs):
        captured.update(kwargs)
        return "response"

    def make_scoped_request(session, method, url, **kwargs):
        captured.update(kwargs)
        return "scoped-response"

    scanner.make_request = make_request
    scanner.make_scoped_session_request = make_scoped_request

    detector = context.for_module("SQLInjectionModuleV5", origin_stage="detection")
    discovery = context.for_module("UniversalCrawlerModule", origin_stage="discovery")

    assert detector.make_request("GET", "https://app.example.test/search") == "response"
    assert captured["_scanner_module_name"] == "SQLInjectionModuleV5"
    assert captured["_scanner_origin_stage"] == "detection"

    assert discovery.make_scoped_session_request(
        object(), "GET", "https://app.example.test/"
    ) == "scoped-response"
    assert captured["_scanner_module_name"] == "UniversalCrawlerModule"
    assert captured["_scanner_origin_stage"] == "discovery"
