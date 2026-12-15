"""Open redirect destination-comparison and payload robustness regression tests."""

import importlib
import logging
from types import SimpleNamespace

from scanner.modules.OpenRedirectModule import OpenRedirectModule

# The modules package re-exports class names that shadow submodules; resolve
# the real module object by path for monkeypatching.
open_redirect_module = importlib.import_module("scanner.modules.OpenRedirectModule")


def _module(target_url="https://app.target.test/"):
    module = object.__new__(OpenRedirectModule)
    module.context = SimpleNamespace(
        target_url=target_url,
        # "full" keeps run() on the active probe path instead of inert checks.
        options={"assessment_mode": "full"},
        findings=[],
    )
    module.context.add_vulnerability = lambda **finding: module.context.findings.append(finding)
    module.logger = logging.getLogger("open-redirect-test")
    module.external_host = "example.org"
    module.max_workers = 2
    return module


# ------------------------------------------------------- _redirect_stays_internal

def test_exact_target_host_is_internal():
    module = _module()
    assert module._redirect_stays_internal("https://app.target.test/home") is True
    assert module._redirect_stays_internal("//app.target.test/home") is True


def test_subdomain_of_target_is_internal():
    module = _module()
    assert module._redirect_stays_internal("https://shop.app.target.test/next") is True


def test_target_host_embedded_in_attacker_domain_is_not_internal():
    """Substring logic used to treat these as internal and hid real findings."""
    module = _module()
    assert module._redirect_stays_internal("https://app.target.test.evil.tld/steal") is False
    assert module._redirect_stays_internal("https://evil.tld/?next=app.target.test") is False


def test_relative_and_empty_locations_are_not_internal():
    module = _module()
    assert module._redirect_stays_internal("/dashboard") is False
    assert module._redirect_stays_internal("") is False


# ------------------------------------------------------------------- payload guard

class _RecordingContext(SimpleNamespace):
    def __init__(self, responses, target_url="https://app.target.test/"):
        self.responses = list(responses)
        self.calls = []
        self.target_url = target_url
        self.options = {}
        self.findings = []

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0) if self.responses else None

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _point():
    return {
        "url": "https://app.target.test/login?next=/home",
        "method": "get",
        "param": "next",
        "input_location": "query",
        "body_kind": "none",
        "context": {"params": {"next": ["/home"]}, "inputs": []},
    }


def _response(status=302, location=None, text=""):
    headers = {}
    if location is not None:
        headers["Location"] = location
    return SimpleNamespace(status_code=status, headers=headers, text=text)


def test_malformed_payloads_are_skipped_without_aborting_the_point():
    # One malformed payload entry followed by a working one: the working probe
    # must still run and be able to raise the finding.
    payloads = [
        {"type": "absolute"},                                # missing value
        {"type": "absolute", "value": None},                 # None value
        {"type": "absolute", "value": 1234},                 # non-string value
        {"type": "absolute", "value": "https://example.org/ok"},
    ]
    context = _RecordingContext([
        _response(200, location=None),                        # baseline response
        _response(302, location="https://example.org/ok"),   # probe response
    ])

    module = _module()
    module.context = context
    module.context.add_vulnerability = context.add_vulnerability

    module._test_point(_point(), payloads)

    # Baseline plus exactly one real probe: malformed entries never sent traffic.
    assert len(context.calls) == 2
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "Open Redirect (Unvalidated Forwarding)"
    assert finding["cwe"] == "CWE-601"
    assert finding["evidence"]["location_header"] == "https://example.org/ok"


def test_external_redirect_with_target_in_query_string_is_reported():
    """Old substring logic saw the target host in the query and hid the finding."""
    payloads = [{"type": "absolute", "value": "https://example.org/poc"}]
    context = _RecordingContext([
        _response(200, location=None),
        _response(302, location="https://example.org/redirect?from=app.target.test"),
    ])

    module = _module()
    module.context = context
    module.context.add_vulnerability = context.add_vulnerability

    module._test_point(_point(), payloads)

    assert len(context.findings) == 1


def test_internal_redirect_is_never_reported():
    payloads = [{"type": "absolute", "value": "https://example.org/poc"}]
    context = _RecordingContext([
        _response(200, location=None),
        # The server normalizes the destination back to the target origin.
        _response(302, location="https://app.target.test/home"),
    ])

    module = _module()
    module.context = context
    module.context.add_vulnerability = context.add_vulnerability

    module._test_point(_point(), payloads)
    assert context.findings == []


# ------------------------------------------------------------------- bounded budget

def test_active_path_caps_and_orders_points(monkeypatch):
    collected = [
        {"url": f"https://app.target.test/p{i}", "method": "get", "param": f"next{i}",
         "input_location": "query", "body_kind": "none", "context": {"params": {}, "inputs": []}}
        for i in range(200)
    ]

    submitted = []

    class _FakeExecutor:
        def __init__(self, max_workers):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def submit(self, fn, point, payloads):
            submitted.append(point)

            class _Future:
                def result(self):
                    return None

            return _Future()

    monkeypatch.setattr(open_redirect_module, "ThreadPoolExecutor", _FakeExecutor)
    monkeypatch.setattr(
        open_redirect_module, "as_completed", lambda futures: list(futures.values())
    )

    module = _module()
    module.context.get_shared_data = lambda key, default=None: set()
    module.context.payloads = {"open_redirect": [{"type": "absolute", "value": "https://example.org/x"}]}
    module._collect_redirect_points = lambda: collected

    module.run()

    assert len(submitted) == module.MAX_POINTS
    # Deterministic ordering: the first MAX_POINTS points by (url, param).
    expected = sorted(
        collected,
        key=lambda p: (str(p.get("url", "")), str(p.get("param", ""))),
    )[: module.MAX_POINTS]
    assert submitted == expected
