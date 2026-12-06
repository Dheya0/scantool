"""Tests for passive browser network and DOM discovery."""

import json
import logging
from types import SimpleNamespace

from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule
from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule


class FakeCrawlerContext:
    def __init__(self, shared=None):
        self.shared = shared or {
            "urls_found": set(),
            "forms_found": [],
            "apis_found": set(),
        }

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, url):
        return url.startswith("https://app.example.test/")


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
    assert form["body_template"] == {"filter": {"term": "books"}, "page": 2}

    adaptive = AdaptiveBehaviorModule.__new__(AdaptiveBehaviorModule)
    adaptive.context = SimpleNamespace(
        get_shared_data=crawler.context.get_shared_data,
        options={},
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
    assert {(field["name"], field["value"]) for field in form["inputs"]} == {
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
