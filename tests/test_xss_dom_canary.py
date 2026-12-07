"""Tests for the constrained reflected-XSS DOM canary path."""

import logging
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse
import importlib

xss_module = importlib.import_module("scanner.modules.XSSModuleV5")
XSSModuleV5 = xss_module.XSSModuleV5


class FakeResponse:
    status_code = 200
    text = "reflected response"
    headers = {"Content-Type": "text/html"}


class FakeContext:
    target_url = "https://app.example.test/search"
    remaining_scan_seconds = 20

    def __init__(self):
        self.calls = []
        self.dom_nonce = None
        self.selenium_driver = SimpleNamespace(
            set_page_load_timeout=lambda _timeout: None,
            get=self._browser_get,
            execute_script=lambda _script: self.dom_nonce,
        )

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return FakeResponse()

    def resolve_outbound_endpoint(self, *_args):
        return True

    def consume_network_operation(self, _kind):
        return True

    def _browser_get(self, _url):
        return None


def _module(context):
    module = XSSModuleV5.__new__(XSSModuleV5)
    module.context = context
    module.logger = logging.getLogger("xss-dom-canary-test")
    return module


def test_shared_payload_sender_forwards_constrained_xss_intent():
    context = FakeContext()
    module = _module(context)
    nonce = "a1b2c3d4e5f60718"
    probe = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        f"onload=\"document.documentElement.setAttribute('data-esscan-xss','{nonce}')\"></svg>"
    )
    point = {
        "url": "https://app.example.test/search",
        "method": "get",
        "param": "q",
        "input_location": "query",
        "body_kind": "none",
        "context": {
            "params": {"q": ["books"]},
            "assessment_probe_kind": "xss_dom_canary",
            "allow_redirects": False,
        },
    }

    response, test_url = module._send_payload(point, probe)

    assert response is not None
    assert parse_qs(urlparse(test_url).query)["q"] == [probe]
    assert context.calls[0][2]["assessment_probe_kind"] == "xss_dom_canary"
    assert context.calls[0][2]["allow_redirects"] is False


def test_browser_verification_requires_exact_dom_nonce(monkeypatch):
    context = FakeContext()
    expected_nonce = "a1b2c3d4e5f60718"
    context.dom_nonce = expected_nonce
    module = _module(context)

    class ImmediateWait:
        def __init__(self, driver, _timeout):
            self.driver = driver

        def until(self, condition):
            if not condition(self.driver):
                raise xss_module.TimeoutException("DOM canary nonce was not observed")
            return True

    monkeypatch.setattr(xss_module, "WebDriverWait", ImmediateWait)

    assert module._verify_dom_canary(
        "https://app.example.test/search?q=canary",
        expected_nonce,
    )

    context.dom_nonce = "different-nonce"
    assert not module._verify_dom_canary(
        "https://app.example.test/search?q=canary",
        expected_nonce,
    )



def test_xss_scan_does_not_initialize_selenium_without_html_reflection():
    context = FakeContext()
    browser_accesses = {"count": 0}

    class LazyContext:
        remaining_scan_seconds = 20

        @property
        def selenium_driver(self):
            browser_accesses["count"] += 1
            return None

        def get_shared_data(self, _key, default=None):
            return default

        def set_shared_data(self, _key, _value):
            return None

        def add_vulnerability(self, **_finding):
            return None

    lazy_context = LazyContext()
    module = _module(lazy_context)
    point = {
        "url": "https://app.example.test/search",
        "method": "get",
        "param": "q",
        "input_location": "query",
        "body_kind": "none",
        "context": {"params": {"q": ["books"]}},
    }
    module._collect_injection_points = lambda: [point]
    module._send_payload = lambda _point, _payload: (
        FakeResponse(), "https://app.example.test/search?q=books"
    )
    module._test_dom_based_xss = lambda _url: None
    module._run_non_destructive_checks()

    assert browser_accesses["count"] == 0
