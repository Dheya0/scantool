"""Regression tests for the default non-destructive assessment policy."""

import pytest

from scanner.safe_assessment import (
    check_safe_request,
    is_safe_assessment,
    is_read_only_assessment_endpoint,
    is_critical_route,
    is_critical_route_active_test_allowed,
    is_critical_route_discovery_allowed,
)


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
    assert reason == "stateful_route_not_probeable_by_default"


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


def test_critical_route_post_requires_explicit_read_only_metadata_not_route_names():
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"json": {"q": "alpha"}},
        assessment_read_only=True,
        require_explicit_read_only=True,
        assessment_read_only_explicit=False,
    )
    assert allowed is False
    assert reason == "post_requires_explicit_read_only_metadata"

    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"json": {"q": "alpha"}},
        assessment_read_only=True,
        require_explicit_read_only=True,
        assessment_read_only_explicit=True,
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_internal_legacy_read_only_marker_is_not_explicit_api_metadata():
    assert not is_read_only_assessment_endpoint(
        "https://app.example.test/api/search",
        {"assessment_read_only": True},
        ("search",),
        require_explicit=True,
    )


def test_explicit_read_only_classifier_disables_route_name_fallback():
    assert is_read_only_assessment_endpoint(
        "https://app.example.test/api/search", {},
        ("graphql", "search"), require_explicit=True,
    ) is False
    assert is_read_only_assessment_endpoint(
        "https://app.example.test/api/search",
        {"read_only": True},
        ("graphql", "search"), require_explicit=True,
    ) is True
    assert is_read_only_assessment_endpoint(
        "https://app.example.test/graphql",
        {"operation_type": "query"},
        (), require_explicit=True,
    ) is True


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



def test_xxe_oast_probe_allows_only_the_exact_operator_generated_callback_host():
    payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE esscan [<!ENTITY esscan SYSTEM "https://unique.oast.example/xxe-canary">]>'
        '<esscan>&esscan;</esscan>'
    )
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/xml/parse",
        {"data": payload},
        assessment_probe_kind="xxe_oast",
        assessment_oast_host="unique.oast.example",
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_xxe_oast_probe_rejects_host_mismatch_and_local_file_access():
    payload = (
        '<!DOCTYPE esscan [<!ENTITY esscan SYSTEM "https://other.oast.example/xxe">]>'
        '<esscan>&esscan;</esscan>'
    )
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/xml/parse",
        {"data": payload},
        assessment_probe_kind="xxe_oast",
        assessment_oast_host="unique.oast.example",
    )
    assert allowed is False
    assert reason == "invalid_xxe_oast_canary"

    file_payload = (
        '<!DOCTYPE esscan [<!ENTITY esscan SYSTEM "file:///etc/passwd">]>'
        '<esscan>&esscan;</esscan>'
    )
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/xml/parse",
        {"data": file_payload},
        assessment_probe_kind="xxe_oast",
        assessment_oast_host="unique.oast.example",
    )
    assert allowed is False
    assert reason == "invalid_xxe_oast_canary"



def test_adaptive_sql_boolean_predicates_are_permitted_for_read_only_routes():
    true_predicate = "alice' AND 'a1b2c3'='a1b2c3"
    false_predicate = "alice' AND 'a1b2c3'='a1b2c3x"

    assert check_safe_request(
        "GET", "https://app.example.test/search",
        {"params": {"q": true_predicate}},
    )[0]
    assert check_safe_request(
        "GET", "https://app.example.test/search",
        {"params": {"q": false_predicate}},
    )[0]
    assert check_safe_request(
        "POST", "https://app.example.test/api/search",
        {"data": {"q": true_predicate}},
        assessment_read_only=True,
    )[0]



@pytest.mark.parametrize(
    "method,url",
    [
        ("GET", "https://app.example.test/account/logout"),
        ("GET", "https://app.example.test/api/v2/users/12/delete.json"),
        ("HEAD", "https://app.example.test/account/reset"),
        ("POST", "https://app.example.test/api/v2/orders/confirm"),
    ],
)
def test_explicit_stateful_routes_are_blocked_even_when_method_is_get_or_post(method, url):
    allowed, reason = check_safe_request(
        method,
        url,
        {"json": {"query": "test"}},
        assessment_read_only=True,
    )
    assert allowed is False
    assert reason == "stateful_route_not_probeable_by_default"


def test_read_only_resource_routes_are_not_blocked_by_action_heuristics():
    allowed, _reason = check_safe_request(
        "GET", "https://app.example.test/api/payment-methods", {}
    )
    assert allowed is True



def test_exact_dom_attribute_xss_canary_is_allowed_for_read_only_get_only():
    nonce = "a1b2c3d4e5f60718"
    probe = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        f"onload=\"document.documentElement.setAttribute('data-esscan-xss','{nonce}')\"></svg>"
    )
    allowed, reason = check_safe_request(
        "GET",
        "https://app.example.test/search",
        {"params": {"q": probe}},
        assessment_probe_kind="xss_dom_canary",
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_dom_xss_canary_rejects_alert_or_network_capable_event_code():
    unsafe_probe = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        "onload=\"fetch('https://example.invalid/')\"></svg>"
    )
    allowed, reason = check_safe_request(
        "GET",
        "https://app.example.test/search",
        {"params": {"q": unsafe_probe}},
        assessment_probe_kind="xss_dom_canary",
    )
    assert allowed is False
    assert reason == "invalid_xss_dom_canary"


def test_dom_xss_canary_is_rejected_for_post_and_stateful_get_routes():
    nonce = "a1b2c3d4e5f60718"
    probe = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        f"onload=\"document.documentElement.setAttribute('data-esscan-xss','{nonce}')\"></svg>"
    )
    post_allowed, post_reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"data": {"q": probe}},
        assessment_read_only=True,
        assessment_probe_kind="xss_dom_canary",
    )
    get_allowed, get_reason = check_safe_request(
        "GET",
        "https://app.example.test/account/logout",
        {"params": {"q": probe}},
        assessment_probe_kind="xss_dom_canary",
    )
    assert post_allowed is False
    assert post_reason == "xss_dom_canary_requires_read_only_get"
    assert get_allowed is False
    assert get_reason == "stateful_route_not_probeable_by_default"



def test_read_only_endpoint_classification_prefers_documented_api_semantics():
    context = {
        "operation_type": "query",
        "operation_id": "searchCatalog",
        "read_only": True,
    }
    assert is_read_only_assessment_endpoint(
        "https://app.example.test/api/v2/catalog/items",
        context,
    )
    assert is_read_only_assessment_endpoint(
        "https://app.example.test/api/diagnostic",
        {},
        ("diagnostic",),
    )
    assert not is_read_only_assessment_endpoint(
        "https://app.example.test/api/v2/catalog/items",
        {},
    )


def test_stateful_route_precedence_cannot_be_overridden_by_query_metadata():
    context = {"operation_type": "query", "read_only": True}
    assert not is_read_only_assessment_endpoint(
        "https://app.example.test/api/v2/orders/confirm",
        context,
    )
    assert not is_read_only_assessment_endpoint(
        "https://app.example.test/api/v2/orders/12/delete.json",
        context,
    )



@pytest.mark.parametrize("operation_type", ["mutation", "subscription", "write"])
def test_stateful_graphql_operation_type_overrides_read_only_flags(operation_type):
    assert not is_read_only_assessment_endpoint(
        "https://app.example.test/graphql",
        {
            "operation_type": operation_type,
            "read_only": True,
            "operation": {"read_only": True},
        },
    )


@pytest.mark.parametrize("url", [
    "https://app.example.test/api/records?action=delete",
    "https://app.example.test/api/records?do=transfer",
    "https://app.example.test/api/records?_method=DELETE",
    "https://app.example.test/api/records?delete=1",
    "https://app.example.test/api/%2564elete",
    "https://app.example.test/api/records?form%5Baction%5D=approve",
])
def test_query_action_parameters_and_encoded_route_actions_are_blocked(url):
    allowed, reason = check_safe_request("GET", url, {})
    assert allowed is False
    assert reason == "stateful_route_not_probeable_by_default"


def test_non_mutating_query_action_does_not_block_read_only_assessment():
    allowed, reason = check_safe_request(
        "GET", "https://app.example.test/api/records?action=search", {}
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


@pytest.mark.parametrize("body", [
    {"action": "delete"},
    {"operation": "transfer"},
    {"workflow": {"operation": {"type": "mutation"}}},
    {"filters": [{"_method": "DELETE"}]},
])
def test_read_only_metadata_cannot_override_stateful_json_body_fields(body):
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"json": body},
        assessment_read_only=True,
        assessment_read_only_explicit=True,
        require_explicit_read_only=True,
    )
    assert allowed is False
    assert reason == "stateful_operation_parameter_not_probeable"


def test_safe_query_operation_body_remains_permitted():
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"json": {"operation": "query", "filters": {"status": "active"}}},
        assessment_read_only=True,
        assessment_read_only_explicit=True,
        require_explicit_read_only=True,
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


@pytest.mark.parametrize("document", [
    "mutation DeleteUser { deleteUser(id: \"fixture\") { id } }",
    "subscription WatchPayments { payments { id } }",
])
def test_safe_graphql_policy_rejects_mutation_and_subscription_documents(document):
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/graphql",
        {"json": {"query": document}},
        assessment_read_only=True,
    )
    assert allowed is False
    assert reason == "stateful_operation_parameter_not_probeable"


def test_safe_graphql_policy_allows_read_query_with_write_word_in_string_or_comment():
    document = '''
        # mutation DeleteUser { this is only a comment }
        query FindText {
            search(query: "the word mutation is ordinary text") { id }
        }
    '''
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/graphql",
        {"json": {"query": document}},
        assessment_read_only=True,
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


@pytest.mark.parametrize("request_kwargs", [
    {"params": [("action", "delete")]},
    {"data": "operation=transfer"},
    {"data": '{"workflow":{"operation":{"type":"mutation"}}}'},
    {"json": {"query": "mutation RemoveRecord { removeRecord { id } }"}},
])
def test_safe_policy_rejects_mutations_in_all_requests_parameter_shapes(request_kwargs):
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        request_kwargs,
        assessment_read_only=True,
    )
    assert allowed is False
    assert reason == "stateful_operation_parameter_not_probeable"


@pytest.mark.parametrize("query_key", [
    "id", "uuid", "objectId", "resourceId", "userId", "accountId", "tenantId",
])
def test_camel_case_object_identifiers_require_critical_route_approval(query_key):
    from scanner.safe_assessment import is_critical_route_active_test_allowed, is_critical_route

    url = f"https://app.example.test/api/lookup?{query_key}=fixture"
    assert is_critical_route(url)
    assert not is_critical_route_active_test_allowed(url, {})


@pytest.mark.parametrize("url", [
    "https://app.example.test/api/deleteUser",
    "https://app.example.test/api/removeAccount.json",
    "https://app.example.test/api/user/updateProfile",
])
def test_camel_case_path_actions_are_not_probeable(url):
    allowed, reason = check_safe_request("GET", url, {})
    assert allowed is False
    assert reason == "stateful_route_not_probeable_by_default"


@pytest.mark.parametrize("header_name", [
    "X-HTTP-Method-Override",
    "X-Method-Override",
    "X-Original-Method",
    "X-HTTP-Method",
])
def test_method_override_headers_cannot_change_request_semantics(header_name):
    allowed, reason = check_safe_request(
        "POST",
        "https://app.example.test/api/search",
        {"headers": {header_name: "DELETE"}},
        assessment_read_only=True,
        assessment_read_only_explicit=True,
    )
    assert allowed is False
    assert reason == "stateful_operation_parameter_not_probeable"


def test_browser_metadata_headers_do_not_trigger_stateful_body_policy():
    browser_headers = {
        "User-Agent": "Mozilla/5.0 Chrome/120.0",
        "Sec-Fetch-User": "?1",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "navigate",
        "Accept": "text/html,application/xhtml+xml",
    }
    allowed, reason = check_safe_request(
        "GET",
        "https://app.example.test/",
        {"headers": browser_headers},
    )
    assert allowed is True
    assert reason == "adaptive_read_only_probe"


def test_only_explicit_method_override_headers_are_rejected():
    from scanner.safe_assessment import has_method_override_headers

    assert has_method_override_headers({"X-HTTP-Method-Override": "DELETE"})
    assert has_method_override_headers({"X-Method-Override": "PATCH"})
    assert not has_method_override_headers({
        "User-Agent": "Mozilla/5.0",
        "Sec-Fetch-User": "?1",
        "X-Requested-With": "XMLHttpRequest",
    })


def test_sensitive_routes_allow_only_bodyless_read_only_discovery_under_target_authorization():
    url = "https://app.example.test/admin/users"

    assert is_critical_route(url) is True
    assert is_critical_route_discovery_allowed(
        url,
        {"authorization": True},
        method="GET",
        request_kwargs={"headers": {"User-Agent": "EthicalSecurityScanner"}},
    ) is True

    # Observation is not permission to send active probes on the parent scan.
    assert is_critical_route_active_test_allowed(url, {"authorization": True}) is False


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.test/admin/users/delete",
        "https://app.example.test/admin/users?action=delete",
        "https://app.example.test/admin/users?access_token=secret",
        "https://app.example.test/admin/users?session_id=private",
    ],
)
def test_sensitive_route_discovery_still_blocks_mutating_or_credential_routes(url):
    assert is_critical_route_discovery_allowed(
        url, {"authorization": True}, method="GET"
    ) is False


def test_sensitive_route_discovery_rejects_non_get_body_and_missing_authorization():
    url = "https://app.example.test/admin/users"
    assert not is_critical_route_discovery_allowed(
        url, {"authorization": True}, method="POST"
    )
    assert not is_critical_route_discovery_allowed(
        url, {"authorization": True}, method="GET",
        request_kwargs={"json": {"search": "ESSCAN_TEST"}},
    )
    assert not is_critical_route_discovery_allowed(
        url, {}, method="GET"
    )


@pytest.mark.parametrize(
    "query_name",
    ["api_key", "apiKey", "private_key", "privateKey", "access_key", "sessionId"],
)
def test_sensitive_route_discovery_rejects_compound_credential_query_names(query_name):
    url = f"https://app.example.test/admin/users?{query_name}=not-exported"
    assert not is_critical_route_discovery_allowed(
        url, {"authorization": True}, method="GET"
    )
