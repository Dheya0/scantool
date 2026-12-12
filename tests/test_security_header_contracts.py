"""Regression tests for CSP parsing, security-header framing and nonce deduplication."""

import logging

from scanner.modules.SecurityHeadersModule import SecurityHeadersModule


class FakeContext:
    def __init__(self):
        self.findings = []

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


class FakeResponse:
    def __init__(self, url, csp):
        self.url = url
        self.status_code = 200
        self.headers = {
            "Content-Type": "text/html; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": csp,
        }


def _module():
    context = FakeContext()
    module = SecurityHeadersModule(context)
    return module, context


def test_style_src_unsafe_inline_does_not_make_script_csp_weak():
    module, context = _module()
    response = FakeResponse(
        "https://app.example.test/",
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
    )

    module.analyze_response(response)
    module.finalize()

    assert not any("Weak Content-Security-Policy" in item["name"] for item in context.findings)
    assert not context.findings


def test_default_src_self_does_not_satisfy_missing_frame_ancestors():
    module, context = _module()
    response = FakeResponse(
        "https://app.example.test/",
        "default-src 'self'; script-src 'self'; style-src 'self'",
    )

    module.analyze_response(response)
    module.finalize()

    assert any(
        item["name"] == "Missing Anti-Clickjacking Header (X-Frame-Options / CSP)"
        for item in context.findings
    )


def test_dynamic_csp_nonces_do_not_create_one_weak_finding_per_response():
    module, context = _module()
    for index in range(41):
        module.analyze_response(FakeResponse(
            f"https://app.example.test/route/{index}",
            "default-src 'self'; "
            f"script-src 'nonce-random-{index}' 'strict-dynamic' 'unsafe-eval'; "
            "style-src 'unsafe-inline'; frame-ancestors 'none'",
        ))

    module.finalize()
    weak_findings = [
        item for item in context.findings
        if "Weak Content-Security-Policy" in item["name"]
    ]

    assert len(weak_findings) == 1
    assert weak_findings[0]["evidence"]["weak_script_directives"] == ["unsafe-eval"]


def test_nonce_and_strict_dynamic_make_unsafe_inline_inactive_for_modern_script_csp():
    module, context = _module()
    response = FakeResponse(
        "https://app.example.test/",
        "default-src 'self'; "
        "script-src 'nonce-per-response' 'strict-dynamic' 'unsafe-inline'; "
        "style-src 'unsafe-inline'; frame-ancestors 'none'",
    )

    module.analyze_response(response)
    module.finalize()

    assert not any("Weak Content-Security-Policy" in item["name"] for item in context.findings)
