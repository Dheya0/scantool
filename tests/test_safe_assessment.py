"""Regression tests for the default non-destructive assessment policy."""

import pytest

from scanner.safe_assessment import check_safe_request, is_safe_assessment


def test_non_destructive_is_default_and_unknown_mode_fails_closed_in_factory():
    assert is_safe_assessment({})
    assert is_safe_assessment({"assessment_mode": "safe"})
    assert is_safe_assessment({"assessment_mode": "unknown"}) is False


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "TRACE", "CONNECT"])
def test_stateful_or_unneeded_methods_are_blocked(method):
    allowed, reason = check_safe_request(method, "https://app.example.test/api/item", {})
    assert allowed is False
    assert reason == "unsupported_or_stateful_http_method"


def test_read_only_post_is_allowed_for_search_and_graphql():
    assert check_safe_request(
        "POST", "https://app.example.test/api/search",
        {"json": {"query": "hello"}},
    )[0]
    assert check_safe_request(
        "POST", "https://app.example.test/graphql",
        {"json": {"query": "{ __typename }"}},
    )[0]
    assert check_safe_request(
        "POST", "https://app.example.test/api/records",
        {"json": {"query": "{ records { id } }"}},
        assessment_read_only=True,
    )[0]
    allowed, reason = check_safe_request(
        "POST", "https://app.example.test/account/update",
        {"json": {"display_name": "alice"}},
        assessment_read_only=True,
    )
    assert allowed is False
    assert reason == "post_requires_read_only_contract"


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.test/search?q=union%20select%20password",
        "https://app.example.test/search?q=sleep%285%29",
        "https://app.example.test/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
        "https://app.example.test/search?q=..%2F..%2Fetc%2Fpasswd",
        "https://app.example.test/search?q=http%3A%2F%2Flocalhost%2F",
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



def test_ordinary_text_is_not_mistaken_for_a_network_destination():
    allowed, _reason = check_safe_request(
        "GET", "https://app.example.test/search", {"params": {"q": "localhost is a word"}}
    )
    assert allowed is True



def test_constant_arithmetic_template_probe_is_permitted_for_ssti_detection():
    allowed, _reason = check_safe_request(
        "GET", "https://app.example.test/render",
        {"params": {"view": "{{7*7}}"}},
    )
    assert allowed is True


def test_identifier_union_select_is_treated_as_data_extraction_not_a_benign_boundary_probe():
    allowed, reason = check_safe_request(
        "GET", "https://app.example.test/search",
        {"params": {"q": "union select password"}},
    )
    assert allowed is False
    assert reason == "active_execution_or_extraction_probe"
