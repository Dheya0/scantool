"""Cache poisoning shared-cache gating and web cache deception regression tests."""

import logging
from types import SimpleNamespace

from scanner.modules.CachePoisoningModule import CachePoisoningModule


def _module():
    module = object.__new__(CachePoisoningModule)
    module.context = SimpleNamespace(findings=[])
    module.logger = logging.getLogger("cache-poisoning-test")

    def add_vulnerability(**finding):
        module.context.findings.append(finding)

    module.context.add_vulnerability = add_vulnerability
    return module


def _response(headers, text="", status_code=200):
    return SimpleNamespace(headers=headers, text=text, status_code=status_code)


# ------------------------------------------------------------------ _is_cacheable

def test_private_directive_is_never_treated_as_shared_cacheable():
    module = _module()
    assert module._is_cacheable(
        _response({"Cache-Control": "private, max-age=600"})
    ) is False
    assert module._is_cacheable(
        _response({"Cache-Control": "max-age=600, private"})
    ) is False


def test_no_store_is_never_cacheable():
    module = _module()
    assert module._is_cacheable(
        _response({"Cache-Control": "no-store, public", "x-cache": "MISS"})
    ) is False


def test_public_and_max_age_remain_cacheable():
    module = _module()
    assert module._is_cacheable(_response({"Cache-Control": "public"})) is True
    assert module._is_cacheable(_response({"Cache-Control": "max-age=300"})) is True


def test_cache_layer_header_alone_is_cacheable():
    module = _module()
    assert module._is_cacheable(_response({"x-cache": "MISS"})) is True
    assert module._is_cacheable(_response({"cf-cache-status": "DYNAMIC"})) is True


def test_private_veto_takes_priority_over_cache_layer_headers():
    """A cache layer header alone cannot outvote an explicit private directive."""
    module = _module()
    assert module._is_cacheable(
        _response({"Cache-Control": "private", "x-cache": "MISS"})
    ) is False


def test_no_cache_with_max_age_zero_is_not_cacheable():
    module = _module()
    assert module._is_cacheable(
        _response({"Cache-Control": "no-cache, max-age=0"})
    ) is False


# ------------------------------------------------------- web cache deception path

class _WcdContext(SimpleNamespace):
    def __init__(self, responses_by_url):
        self.responses_by_url = responses_by_url
        self.calls = []
        self.findings = []
        self.options = {}

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        handler = self.responses_by_url.get(url)
        if callable(handler):
            return handler()
        return None

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _wcd_module(context):
    module = object.__new__(CachePoisoningModule)
    module.context = context
    module.logger = logging.getLogger("cache-poisoning-wcd-test")
    return module


def test_web_cache_deception_normalizes_suffix_without_leading_slash():
    protected_body = "A" * 400 + "<div>account page</div>"
    context = _WcdContext({
        "https://app.example.test/account": lambda: _response(
            {"Cache-Control": "public, max-age=600"}, protected_body
        ),
        "https://app.example.test/account/style.css": lambda: _response(
            {"Content-Type": "text/html"}, protected_body  # uncacheable ghost
        ),
        "https://app.example.test/profile": lambda: _response(
            {"Cache-Control": "public, max-age=600"}, protected_body
        ),
        "https://app.example.test/profile/logo.png": lambda: _response(
            {"Cache-Control": "public, max-age=600"}, protected_body  # cacheable ghost
        ),
    })

    module = _wcd_module(context)
    module._test_web_cache_deception(
        ["https://app.example.test/account", "https://app.example.test/profile"],
        ["style.css", "/logo.png"],
    )

    requested_urls = [url for _, url, _ in context.calls]
    assert "https://app.example.test/account/style.css" in requested_urls
    assert "https://app.example.test/profile/logo.png" in requested_urls

    # The cacheable ghost that echoed the protected body must raise the finding.
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "Potential Web Cache Deception"
    assert finding["evidence"]["url"] == "https://app.example.test/profile/logo.png"
    assert finding["evidence"]["suffix"] == "/logo.png"


def test_web_cache_deception_skips_private_ghost_responses():
    protected_body = "B" * 400
    context = _WcdContext({
        "https://app.example.test/account": lambda: _response(
            {"Cache-Control": "public, max-age=600"}, protected_body
        ),
        # Ghost URL serves the protected body but marks it private: a shared
        # cache must not store it, so no deception finding may be reported.
        "https://app.example.test/account/style.css": lambda: _response(
            {"Cache-Control": "private"}, protected_body
        ),
    })

    module = _wcd_module(context)
    module._test_web_cache_deception(["https://app.example.test/account"], ["/style.css"])

    assert context.findings == []
    assert context.calls[1][1] == "https://app.example.test/account/style.css"


# --------------------------------------------------------- unkeyed reflection path

class _UnkeyedContext(SimpleNamespace):
    def __init__(self, baseline):
        self.baseline = baseline
        self.calls = []
        self.findings = []
        self.options = {}

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        injected = kwargs.get("headers", {}).get("X-Forwarded-Host", "")
        # Echo the injected unkeyed header value back through response headers.
        return _response({"X-Forwarded-Host": injected}, injected)

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_unkeyed_reflection_reports_cacheable_reflection():
    context = _UnkeyedContext(
        baseline=_response({"Cache-Control": "public, max-age=300"}, "plain page"),
    )

    module = _wcd_module(context)
    module._test_unkeyed_reflection(
        "https://app.example.test/public-page",
        context.baseline,
        ["X-Forwarded-Host"],
    )

    assert len(context.calls) == 1
    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "Unkeyed Header Reflection — Cache Poisoning Potential"
    assert finding["evidence"]["header"] == "X-Forwarded-Host"
    assert finding["evidence"]["reflected"] is True
    # The finding must never retain the raw injected value beyond its prefix.
    assert finding["evidence"]["injected_value"].startswith("cache-poison-")
