"""Tests for evidence-calibrated, static CSRF review candidates."""

import logging
import re

from scanner.modules.CSRFModule import CSRFModule


class FakeContext:
    def __init__(self, cookies=None):
        self.shared = {"cookies_found": cookies or []}
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module(cookies=None):
    module = CSRFModule.__new__(CSRFModule)
    module.context = FakeContext(cookies)
    module.logger = logging.getLogger("csrf-review-test")
    module.csrf_token_names = re.compile(
        r"csrf_token|_csrf|csrf-token|authenticity_token|__RequestVerificationToken|xsrf",
        re.I,
    )
    return module


def test_missing_visible_token_is_reported_as_candidate_not_confirmed_vulnerability():
    module = _module()
    module._analyze_form_for_csrf({
        "url": "https://app.example.test/profile",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "inputs": [{"name": "display_name", "type": "text"}],
        "cookie_authenticated": True,
    })

    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["severity"] == "Info"
    assert finding["evidence"]["candidate_only"] is True
    assert finding["evidence"]["cross_site_request_sent"] is False
    assert finding["confidence"] <= 0.50


def test_hidden_csrf_token_prevents_missing_token_candidate():
    module = _module()
    module._analyze_form_for_csrf({
        "url": "https://app.example.test/profile",
        "method": "POST",
        "inputs": [
            {"name": "display_name", "type": "text"},
            {"name": "_csrf", "type": "hidden"},
        ],
    })
    assert module.context.findings == []


def test_samesite_cookie_and_bearer_header_are_recorded_as_context_not_ignored():
    module = _module(cookies=[{
        "name": "session",
        "attributes": {"SameSite": "Strict"},
    }])
    module._analyze_form_for_csrf({
        "url": "https://app.example.test/api/profile",
        "method": "POST",
        "headers": {"Authorization": "Bearer <redacted>"},
        "inputs": [{"name": "display_name"}],
        "cookie_authenticated": True,
    })

    finding = module.context.findings[0]
    evidence = finding["evidence"]
    assert evidence["authorization_header_present"] is True
    assert evidence["same_site_cookie_signals"][0]["same_site"] == "Strict"
    assert "same_site_lax_or_strict_cookie_observed" in evidence["risk_signals"]
