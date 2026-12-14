"""Tests for passive browser network and DOM discovery."""

import json
import logging
from types import SimpleNamespace

from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule
from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule
from scanner.scan_context import ScanContext
from scanner.scanner_core import EthicalSecurityScannerV7
import threading


class FakeCrawlerContext:
    def __init__(self, shared=None):
        self.shared = shared or {
            "urls_found": set(),
            "forms_found": [],
            "apis_found": set(),
        }
        self.target_url = "https://app.example.test/"
        self._browser_replay_forms = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, url):
        return url.startswith("https://app.example.test/")

    @property
    def browser_replay_forms(self):
        return list(self._browser_replay_forms)

    def add_browser_replay_form(self, form):
        if any(
            item.get("url") == form.get("url")
            and item.get("method") == form.get("method")
            for item in self._browser_replay_forms
        ):
            return False
        self._browser_replay_forms.append(form)
        return True


class FakeBrowserDriver:
    def __init__(self, messages=None, dom=None):
        self.messages = messages or []
        self.dom = dom or {}

    def get_log(self, _name):
        return [{"message": json.dumps({"message": item})} for item in self.messages]

    def execute_script(self, _script):
        return self.dom


def make_crawler(shared=None):
    crawler = UniversalCrawlerModule.__new__(UniversalCrawlerModule)
    crawler.context = FakeCrawlerContext(shared)
    crawler.logger = logging.getLogger("browser-discovery-tests")
    crawler.urls_found = crawler.context.get_shared_data("urls_found", set())
    crawler.forms_found = crawler.context.get_shared_data("forms_found", [])
    crawler.apis_found = crawler.context.get_shared_data("apis_found", set())
    crawler._is_valid_target = crawler.context.is_in_scope
    crawler._browser_inflight_requests = {}
    crawler._browser_observation_sequence = 0
    crawler._browser_session_id = "scan-session-test"
    crawler._browser_frame_pages = {}
    crawler._browser_frame_loaders = {}
    crawler._browser_websocket_requests = {}
    crawler._websocket_frames_seen = 0
    crawler._websocket_frame_observations = []
    crawler.assets_found = set()
    crawler._browser_inflight_requests = {}
    crawler._browser_observation_sequence = 0
    crawler._normalize_url = lambda value, _base: value
    return crawler


def test_captures_scoped_xhr_json_request_and_correlated_response():
    crawler = make_crawler()
    driver = FakeBrowserDriver([
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-1",
                "type": "Fetch",
                "initiator": {"type": "script"},
                "request": {
                    "url": "https://app.example.test/api/search",
                    "method": "POST",
                    "headers": {"Content-Type": "application/json", "Authorization": "must-not-be-stored"},
                    "postData": json.dumps({"filter": {"term": "books"}, "page": 2}),
                },
            },
        },
        {
            "method": "Network.responseReceived",
            "params": {
                "requestId": "req-1",
                "response": {"status": 200, "mimeType": "application/json", "fromServiceWorker": False},
            },
        },
    ])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    assert "https://app.example.test/api/search" in crawler.apis_found
    observed = crawler.context.shared["browser_network_observations"][0]
    assert observed["method"] == "POST"
    assert observed["response_status"] == 200
    assert observed["response_mime_type"] == "application/json"
    assert "Authorization" not in observed

    form = crawler.forms_found[0]
    assert form["source"] == "browser_network"
    assert form["content_type"] == "json"
    assert {item["name"] for item in form["inputs"]} == {"filter.term", "page"}
    assert "body_template" not in form
    assert all("value" not in item for item in form["inputs"])
    assert crawler.context.browser_replay_forms[0]["body_template"] == {"filter": {"term": "books"}, "page": 2}

    adaptive = AdaptiveBehaviorModule.__new__(AdaptiveBehaviorModule)
    adaptive.context = SimpleNamespace(
        get_shared_data=crawler.context.get_shared_data,
        options={},
        browser_replay_forms=crawler.context.browser_replay_forms,
    )
    points = adaptive._collect_injection_points()
    browser_points = [item for item in points if item["context"].get("source") == "browser_network"]
    assert {item["param"] for item in browser_points} == {"filter.term", "page"}
    assert all(item["method"] == "post" for item in browser_points)


def test_captures_urlencoded_body_inputs():
    crawler = make_crawler()
    driver = FakeBrowserDriver([{
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": "req-form",
            "type": "XHR",
            "request": {
                "url": "https://app.example.test/api/preferences",
                "method": "PATCH",
                "headers": {"content-type": "application/x-www-form-urlencoded"},
                "postData": "theme=dark&items_per_page=25",
            },
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    form = crawler.forms_found[0]
    assert form["content_type"] == "form"
    assert {field["name"] for field in form["inputs"]} == {"theme", "items_per_page"}
    assert all("value" not in field for field in form["inputs"])
    transient = crawler.context.browser_replay_forms[0]
    assert {(field["name"], field["value"]) for field in transient["inputs"]} == {
        ("theme", "dark"),
        ("items_per_page", "25"),
    }


def test_sensitive_body_is_not_retained_as_a_browser_replay_form():
    crawler = make_crawler()
    driver = FakeBrowserDriver([{
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": "req-login",
            "type": "Fetch",
            "request": {
                "url": "https://app.example.test/api/login",
                "method": "POST",
                "headers": {"content-type": "application/json"},
                "postData": json.dumps({"username": "alice", "password": "not-retained"}),
            },
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    assert crawler.forms_found == []
    assert crawler.context.browser_replay_forms == []
    assert crawler.context.shared["browser_network_observations"][0]["url"].endswith("/api/login")


def test_out_of_scope_browser_request_is_neither_discovered_nor_recorded():
    crawler = make_crawler()
    driver = FakeBrowserDriver([{
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": "req-external",
            "type": "XHR",
            "request": {
                "url": "https://outside.example.org/private",
                "method": "GET",
                "headers": {},
            },
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    assert crawler.context.shared["browser_network_observations"] == []
    assert crawler.apis_found == set()


def test_dom_transition_stores_structure_and_text_digest_only():
    crawler = make_crawler()
    driver = FakeBrowserDriver(dom={
        "title": "Search",
        "ready_state": "complete",
        "element_count": 100,
        "link_count": 10,
        "form_count": 1,
        "control_count": 4,
        "forms": [{"method": "post", "action": "/search", "fields": [{"name": "q", "type": "text"}]}],
        "visible_text": "confidential visible page contents",
    })

    before = crawler._capture_dom_state(driver, "https://app.example.test/search", "before_scroll")
    driver.dom["element_count"] = 120
    driver.dom["link_count"] = 15
    driver.dom["visible_text"] = "confidential visible page contents plus loaded content"
    after = crawler._capture_dom_state(driver, "https://app.example.test/search", "after_scroll")
    crawler._record_dom_transition("https://app.example.test/search", before, after)

    transition = crawler.context.shared["browser_dom_transitions"][0]
    assert "element_count" in transition["changed_features"]
    assert "visible_text_sha256" in transition["changed_features"]
    serialized = json.dumps(transition)
    assert "confidential visible page contents" not in serialized
    assert "confidential" not in serialized


def test_adaptive_probe_evidence_does_not_echo_application_values():
    label = AdaptiveBehaviorModule._safe_probe_label("private-customer-identifier")
    assert label["value_type"] == "str"
    assert label["length"] > 0
    assert "private-customer-identifier" not in json.dumps(label)
    assert len(label["sha256"]) == 64


def test_correlates_response_events_across_separate_performance_log_drains():
    crawler = make_crawler()
    first = FakeBrowserDriver([{
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": "cross-batch-1",
            "type": "Fetch",
            "timestamp": 100.5,
            "frameId": "frame-main",
            "loaderId": "loader-main",
            "documentURL": "https://app.example.test/profile?access_token=topsecret",
            "initiator": {"type": "script"},
            "request": {
                "url": "https://app.example.test/api/profile?email=private%40example.test&view=full",
                "method": "GET",
                "headers": {},
            },
        },
    }])
    crawler._extract_network_logs(first, "https://app.example.test/")

    second = FakeBrowserDriver([
        {
            "method": "Network.responseReceived",
            "params": {
                "requestId": "cross-batch-1",
                "response": {"status": 206, "mimeType": "application/json", "fromServiceWorker": False},
            },
        },
        {
            "method": "Network.loadingFinished",
            "params": {"requestId": "cross-batch-1", "encodedDataLength": 321},
        },
    ])
    crawler._extract_network_logs(second, "https://app.example.test/")

    observation = crawler.context.shared["browser_network_observations"][0]
    assert observation["response_status"] == 206
    assert observation["loading_finished"] is True
    assert observation["encoded_data_length"] == 321
    assert observation["sequence_index"] == 1
    assert "access_token=%5BREDACTED%5D" in observation["source_page"]
    assert "email=%5BREDACTED%5D" in observation["url"]
    assert "private%40example.test" not in str(crawler.context.shared)
    assert "topsecret" not in str(crawler.context.shared)


def test_records_cross_page_and_same_document_navigation_within_one_session():
    crawler = make_crawler()
    first = FakeBrowserDriver([{
        "method": "Page.frameNavigated",
        "params": {
            "timestamp": 1.0,
            "frame": {
                "id": "main-frame",
                "loaderId": "loader-login",
                "url": "https://app.example.test/login?access_token=super-secret",
            },
        },
    }])
    crawler._extract_network_logs(first, "https://app.example.test/")

    second = FakeBrowserDriver([
        {
            "method": "Page.frameNavigated",
            "params": {
                "timestamp": 2.0,
                "frame": {
                    "id": "main-frame",
                    "loaderId": "loader-dashboard",
                    "url": "https://app.example.test/dashboard",
                },
            },
        },
        {
            "method": "Page.navigatedWithinDocument",
            "params": {
                "timestamp": 2.5,
                "frameId": "main-frame",
                "url": "https://app.example.test/dashboard?tab=activity",
            },
        },
    ])
    crawler._extract_network_logs(second, "https://app.example.test/")

    events = crawler.context.shared["browser_navigation_events"]
    assert [item["event_type"] for item in events] == ["document", "document", "same_document"]
    assert events[0]["from_page"] == ""
    assert events[1]["from_page"].endswith("/login?access_token=%5BREDACTED%5D")
    assert events[1]["to_page"].endswith("/dashboard")
    assert events[2]["from_page"].endswith("/dashboard")
    assert events[2]["to_page"].endswith("/dashboard?tab=activity")
    assert events[2]["loader_id"] == "loader-dashboard"
    assert len({item["browser_session_id"] for item in events}) == 1
    assert "super-secret" not in str(events)


def test_ignores_out_of_scope_main_frame_navigation():
    crawler = make_crawler()
    driver = FakeBrowserDriver([{
        "method": "Page.frameNavigated",
        "params": {
            "frame": {
                "id": "main-frame",
                "loaderId": "external-loader",
                "url": "https://outside.example.org/landing",
            },
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    assert crawler.context.shared.get("browser_navigation_events", []) == []


def test_scan_context_transient_replay_store_delegates_to_scanner_engine():
    class ScannerStub:
        def __init__(self):
            self.results = {"context": {}}
            self._browser_replay_forms = []
            self._browser_replay_forms_lock = threading.Lock()

        def add_browser_replay_form(self, form):
            return EthicalSecurityScannerV7.add_browser_replay_form(self, form)

        def get_browser_replay_forms(self):
            return EthicalSecurityScannerV7.get_browser_replay_forms(self)

        def clear_browser_replay_forms(self):
            EthicalSecurityScannerV7.clear_browser_replay_forms(self)

    scanner = ScannerStub()
    context = ScanContext(scanner)
    assert context.add_browser_replay_form({
        "url": "https://app.example.test/api/items",
        "method": "post",
        "body_content_type": "application/json",
    })
    assert len(context.browser_replay_forms) == 1
    context.clear_browser_replay_forms()
    assert scanner._browser_replay_forms == []



def test_captures_websocket_frame_metadata_without_retaining_payload_values():
    crawler = make_crawler()
    driver = FakeBrowserDriver([
        {
            "method": "Network.webSocketCreated",
            "params": {
                "requestId": "ws-1",
                "url": "wss://app.example.test/live?access_token=very-secret",
                "initiator": {"type": "script"},
            },
        },
        {
            "method": "Network.webSocketHandshakeResponseReceived",
            "params": {
                "requestId": "ws-1",
                "response": {"status": 101, "headers": {"Upgrade": "websocket"}},
            },
        },
        {
            "method": "Network.webSocketFrameReceived",
            "params": {
                "requestId": "ws-1",
                "timestamp": 2.0,
                "response": {
                    "opcode": 1,
                    "payloadData": "private websocket message",
                },
            },
        },
        {
            "method": "Network.webSocketClosed",
            "params": {"requestId": "ws-1"},
        },
    ])

    crawler._extract_network_logs(driver, "https://app.example.test/dashboard")

    observations = crawler.context.shared["browser_network_observations"]
    websocket = next(item for item in observations if item["resource_type"] == "WebSocket")
    frames = crawler.context.shared["websocket_frame_observations"]
    summary = crawler.context.shared["websocket_frame_capture_summary"]
    assert websocket["method"] == "WEBSOCKET"
    assert websocket["response_status"] == 101
    assert websocket["handshake_observed"] is True
    assert websocket["closed"] is True
    assert websocket["websocket_frames_recorded"] is True
    assert websocket["websocket_frames_received"] == 1
    assert len(frames) == 1
    assert frames[0]["direction"] == "received"
    assert frames[0]["opcode"] == 1
    assert frames[0]["payload_bytes"] == len("private websocket message")
    assert frames[0]["payload_sha256"]
    assert frames[0]["payload_captured"] is False
    assert summary["frames_observed"] == 1
    assert summary["payload_values_persisted"] is False
    assert "very-secret" not in repr({"observations": observations, "frames": frames})
    assert "private websocket message" not in repr({"observations": observations, "frames": frames})



def test_dynamic_browser_policy_skip_is_reported_as_websocket_not_tested():
    crawler = make_crawler()
    crawler.dynamic_analysis = False
    crawler.dynamic_analysis_requested = True
    crawler.dynamic_analysis_skip_reason = (
        "dynamic_browser_crawling_disabled_until_request_level_path_interception"
    )
    crawler.async_enabled = False
    crawler._parse_sitemap = lambda *_args: None
    crawler._crawl_static_sync = lambda *_args: None
    crawler._save_state_to_context = lambda: None

    crawler.run()

    summary = crawler.context.shared["websocket_frame_capture_summary"]
    assert summary["capture_status"] == "not_tested"
    assert summary["skip_reason_code"] == (
        "dynamic_browser_crawling_disabled_until_request_level_path_interception"
    )
    assert summary["frame_capture_complete"] is False
    assert summary["payload_values_persisted"] is False


def test_ignores_out_of_scope_websocket_handshakes():
    crawler = make_crawler()
    driver = FakeBrowserDriver([{
        "method": "Network.webSocketCreated",
        "params": {
            "requestId": "ws-outside",
            "url": "wss://outside.example.org/live",
            "initiator": {"type": "script"},
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    assert not any(
        item.get("resource_type") == "WebSocket"
        for item in crawler.context.shared.get("browser_network_observations", [])
    )


def test_captures_sse_message_counts_without_storing_event_data():
    crawler = make_crawler()
    driver = FakeBrowserDriver([
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "event-source-1",
                "type": "EventSource",
                "timestamp": 1.0,
                "frameId": "main-frame",
                "loaderId": "loader-home",
                "documentURL": "https://app.example.test/",
                "request": {
                    "url": "https://app.example.test/events",
                    "method": "GET",
                    "headers": {"Accept": "text/event-stream"},
                },
            },
        },
        {
            "method": "Network.responseReceived",
            "params": {
                "requestId": "event-source-1",
                "response": {"status": 200, "mimeType": "text/event-stream"},
            },
        },
        {
            "method": "Network.eventSourceMessageReceived",
            "params": {
                "requestId": "event-source-1",
                "timestamp": 2.0,
                "eventName": "account-update",
                "eventId": "private-id",
                "data": "private account details",
            },
        },
    ])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    event = next(
        item for item in crawler.context.shared["browser_network_observations"]
        if item["resource_type"] == "EventSource"
    )
    assert event["protocol"] == "server_sent_events"
    assert event["response_status"] == 200
    assert event["response_mime_type"] == "text/event-stream"
    assert event["eventsource_messages_seen"] == 1
    serialized = repr(crawler.context.shared["browser_network_observations"])
    assert "private account details" not in serialized
    assert "private-id" not in serialized


def test_captures_css_asset_references_without_queueing_assets_as_pages():
    from urllib.parse import urljoin

    crawler = make_crawler()
    crawler._normalize_url = lambda value, base: urljoin(base, value)
    links, scripts = crawler._extract_from_content(
        """
        @import url('/theme/rtl.css');
        @font-face { src: url('/assets/fonts/app.woff2'); }
        .hero { background: url('https://outside.example.org/pixel.png'); }
        """,
        "https://app.example.test/css/site.css",
        "text/css; charset=utf-8",
    )

    assert links == set()
    assert scripts == set()
    assert "https://app.example.test/theme/rtl.css" in crawler.assets_found
    assert "https://app.example.test/assets/fonts/app.woff2" in crawler.assets_found
    assert all("outside.example.org" not in item for item in crawler.assets_found)
    assert crawler.urls_found == set()


def test_text_content_type_detection_accepts_vendor_json_and_graphql_json():
    crawler = make_crawler()
    assert crawler._is_textual_content_type("application/vnd.api+json")
    assert crawler._is_textual_content_type("application/graphql-response+json")
    assert crawler._is_textual_content_type("application/problem+json")
    assert crawler._is_textual_content_type("text/event-stream")
    assert not crawler._is_textual_content_type("application/octet-stream")


def test_classifies_graphql_json_operations_without_retaining_query_body():
    crawler = make_crawler()
    query_text = "query GetAccount { account { id email } }"
    driver = FakeBrowserDriver([{
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": "req-custom-graphql",
            "type": "Fetch",
            "initiator": {"type": "script"},
            "request": {
                "url": "https://app.example.test/api/execute",
                "method": "POST",
                "headers": {"content-type": "application/json"},
                "postData": json.dumps({
                    "operationName": "GetAccount",
                    "query": query_text,
                    "variables": {"accountId": "synthetic-account-1"},
                }),
            },
        },
    }])

    crawler._extract_network_logs(driver, "https://app.example.test/")

    observed = crawler.context.shared["browser_network_observations"][0]
    assert observed["url"] == "https://app.example.test/api/execute"
    assert observed["protocol"] == "graphql"
    assert observed["graphql_operation_present"] is True
    # No raw query, variables, or arbitrary request body enter persistent discovery data.
    persisted = json.dumps({
        "observations": crawler.context.shared["browser_network_observations"],
        "forms": crawler.forms_found,
    }, ensure_ascii=False)
    assert query_text not in persisted
    assert "synthetic-account-1" not in persisted
    assert crawler.forms_found == []
    assert crawler.context.browser_replay_forms == []


def test_graphql_protocol_detector_handles_content_type_and_persisted_queries():
    detector = UniversalCrawlerModule._is_graphql_browser_request

    assert detector(
        {"postData": "{ account { id } }"},
        "application/graphql",
    )
    assert detector(
        {"postData": json.dumps({"query": "{ __typename }"})},
        "application/json",
    )
    assert detector(
        {"postData": json.dumps({
            "operationName": "GetAccount",
            "extensions": {"persistedQuery": {"version": 1, "sha256Hash": "a" * 64}},
        })},
        "application/json",
    )
    assert not detector(
        {"postData": json.dumps({"query": "please search for my invoices"})},
        "application/json",
    )



def test_html_stylesheets_icons_and_scripts_are_assets_not_routes():
    from urllib.parse import urljoin

    crawler = make_crawler()
    crawler._normalize_url = lambda value, base: urljoin(base, value)
    links, scripts = crawler._extract_from_content(
        """
        <html><head>
          <link rel="stylesheet" href="/css/custom.css">
          <link rel="icon" href="/favicon.ico">
          <link rel="manifest" href="/manifest.webmanifest">
          <script src="/js/runtime.js"></script>
        </head><body>
          <a href="/products">Products</a>
          <iframe src="/help/embed"></iframe>
        </body></html>
        """,
        "https://app.example.test/",
        "text/html",
    )

    assert links == {"https://app.example.test/products", "https://app.example.test/help/embed"}
    assert scripts == {"https://app.example.test/js/runtime.js"}
    assert crawler.assets_found == {
        "https://app.example.test/css/custom.css",
        "https://app.example.test/favicon.ico",
        "https://app.example.test/manifest.webmanifest",
        "https://app.example.test/js/runtime.js",
    }


def test_async_crawl_does_not_insert_script_files_into_route_inventory():
    import asyncio

    crawler = make_crawler()
    crawler.scripts_parsed = set()
    crawler._record_asset_reference = lambda raw, base: crawler.assets_found.add(
        __import__("urllib.parse", fromlist=["urljoin"]).urljoin(base, raw)
    ) or raw

    async def fake_fetch(*_args):
        return "<html></html>", "text/html"

    async def fake_parse(*_args):
        return None

    crawler._fetch_async = fake_fetch
    crawler._extract_from_content = lambda *_args: (
        {"https://app.example.test/products"},
        {"https://app.example.test/js/app.js"},
    )
    crawler._fetch_and_parse_js_async = fake_parse
    asyncio.run(crawler._process_url_async("https://app.example.test/", 0, object()))

    assert crawler.urls_found == {
        "https://app.example.test/", "https://app.example.test/products"
    }
    assert "https://app.example.test/js/app.js" in crawler.assets_found
