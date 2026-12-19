"""Low-impact regression tests for WAF/CDN fingerprinting."""

from types import SimpleNamespace

from scanner.modules.WAFDetectionModule import WAFDetectionModule


class StubContext:
    target_url = "https://app.example.test/"
    options = {"authorization": True, "timeout": 10}

    def __init__(self, response):
        self.response = response
        self.shared = {}
        self.findings = []
        self.calls = []

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.response

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_cloudflare_challenge_is_identified_from_one_passive_response():
    response = SimpleNamespace(
        status_code=403,
        headers={
            "Server": "cloudflare",
            "CF-Ray": "ray-id-redacted",
            "CF-Mitigated": "challenge",
            "Content-Type": "text/html",
        },
        text="<html><title>Just a moment...</title>Cloudflare Ray ID</html>",
    )
    context = StubContext(response)

    WAFDetectionModule(context).run()

    summary = context.shared["waf_assessment"]
    assert summary["edge_provider"] == "Cloudflare"
    assert summary["waf_provider"] == "Cloudflare"
    assert summary["challenge_observed"] is True
    assert summary["cloudflare_challenge_observed"] is True
    assert summary["edge_block_observed"] is True
    assert summary["active_bypass_attempted"] is False
    assert summary["attack_payloads_sent"] is False
    assert summary["requests_used_for_fingerprint"] == 1
    assert len(context.calls) == 1
    method, _url, kwargs = context.calls[0]
    assert method == "GET"
    assert kwargs["passive_discovery"] is True
    assert not any(key in kwargs for key in ("params", "data", "json"))
    assert context.findings[0]["severity"] == "Info"


def test_cloudflare_edge_without_challenge_does_not_claim_origin_identity():
    response = SimpleNamespace(
        status_code=200,
        headers={"Server": "cloudflare", "CF-Ray": "ray-id-redacted"},
        text="<html>Public application page</html>",
    )
    context = StubContext(response)

    WAFDetectionModule(context).run()

    summary = context.shared["waf_assessment"]
    assert summary["edge_provider"] == "Cloudflare"
    assert summary["challenge_observed"] is False
    assert summary["edge_block_observed"] is False
    assert summary["origin_visibility"] == "masked_or_not_disclosed_by_edge"
    assert "origin_hints" not in summary or not summary["origin_hints"]
    assert context.findings == []


def test_unidentified_forbidden_response_is_reported_without_guessing_a_waf():
    response = SimpleNamespace(
        status_code=403,
        headers={"Content-Type": "text/html"},
        text="<html>Forbidden</html>",
    )
    context = StubContext(response)

    WAFDetectionModule(context).run()

    summary = context.shared["waf_assessment"]
    assert summary["edge_provider"] is None
    assert summary["waf_provider"] is None
    assert summary["response_classification"] == "access_denied_or_filtered_response"
    assert summary["confidence"] == "low"
    assert summary["challenge_observed"] is False
    assert context.findings == []


def test_unavailable_baseline_does_not_retry_or_attempt_bypass():
    context = StubContext(None)

    WAFDetectionModule(context).run()

    summary = context.shared["waf_assessment"]
    assert summary["status"] == "unavailable"
    assert summary["active_bypass_attempted"] is False
    assert summary["attack_payloads_sent"] is False
    assert summary["requests_used_for_fingerprint"] == 1
    assert len(context.calls) == 1


def test_edge_provider_and_waf_provider_are_distinguished_when_both_are_observed():
    response = SimpleNamespace(
        status_code=403,
        headers={
            "Server": "cloudflare",
            "CF-Ray": "ray-id-redacted",
            "X-Amzn-WAF-Action": "BLOCK",
            "Content-Type": "text/html",
        },
        text="<html>Request blocked</html>",
    )
    context = StubContext(response)

    WAFDetectionModule(context).run()

    summary = context.shared["waf_assessment"]
    assert summary["edge_provider"] == "Cloudflare"
    assert summary["waf_provider"] == "AWS WAF"
    assert summary["response_classification"] == "edge_or_waf_block"
    assert summary["edge_block_observed"] is True
    assert summary["challenge_observed"] is False
