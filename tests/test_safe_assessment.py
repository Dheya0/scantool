"""Regression tests for the default non-destructive assessment policy."""

import pytest

from scanner.safe_assessment import check_safe_request, is_safe_assessment


def test_non_destructive_is_default_and_unknown_mode_fails_closed_in_factory():
    assert is_safe_assessment({})
    assert is_safe_assessment({"assessment_mode": "safe"})
    assert is_safe_assessment({"assessment_mode": "unknown"}) is False


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"])
def test_state_changing_methods_are_blocked(method):
    allowed, reason = check_safe_request(method, "https://app.example.test/api/item", {})
    assert allowed is False
    assert reason == "state_changing_http_method"


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.test/search?q=union%20select%20password",
        "https://app.example.test/search?q=sleep%285%29",
        "https://app.example.test/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
        "https://app.example.test/search?q=..%2F..%2Fetc%2Fpasswd",
        "https://app.example.test/search?q=%7B%7B7*7%7D%7D",
        "https://app.example.test/search?q=localhost",
        "https://app.example.test/search?q=http%3A%2F%2F127.0.0.1%2F",
    ],
)
def test_exploit_style_payloads_and_internal_destinations_are_blocked(url):
    allowed, reason = check_safe_request("GET", url, {})
    assert allowed is False
    assert reason in {
        "active_execution_or_extraction_probe",
        "internal_or_special_destination_probe",
    }


def test_inert_shape_boundary_and_marker_probes_are_permitted():
    for value in ("alpha-123", "alpha-123'", " ", '<esscan-canary data-esscan="abc"></esscan-canary>'):
        allowed, _reason = check_safe_request(
            "GET", "https://app.example.test/search", {"params": {"q": value}}
        )
        assert allowed is True


def test_url_parameter_cannot_turn_the_scanner_into_an_internal_network_probe():
    allowed, reason = check_safe_request(
        "GET", "https://app.example.test/fetch",
        {"params": {"url": "http://169.254.169.254/latest/meta-data/"}},
    )
    assert allowed is False
    assert reason == "internal_or_special_destination_probe"
