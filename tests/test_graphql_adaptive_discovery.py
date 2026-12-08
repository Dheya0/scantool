"""Regression tests for protocol-driven GraphQL endpoint discovery."""

import logging
from types import SimpleNamespace

from scanner.modules.GraphQLSecurityModule import GraphQLSecurityModule


def _module(observations=None, **shared):
    store = {
        "browser_network_observations": observations or [],
        "js_endpoints": set(),
        "apis_found": set(),
        "urls_found": set(),
    }
    store.update(shared)
    context = SimpleNamespace(
        target_url="https://app.example.test/",
        get_shared_data=lambda key, default=None: store.get(key, default),
        is_in_scope=lambda url: isinstance(url, str) and url.startswith(
            "https://app.example.test/"
        ),
    )
    module = GraphQLSecurityModule.__new__(GraphQLSecurityModule)
    module.context = context
    module.logger = logging.getLogger("graphql-adaptive-discovery-tests")
    return module


def test_custom_graphql_endpoint_from_browser_observation_is_prioritized():
    module = _module(observations=[
        {
            "url": "https://app.example.test/api/execute",
            "method": "POST",
            "protocol": "graphql",
            "graphql_operation_present": True,
            "request_content_type": "application/json",
        },
    ])

    candidates = module._collect_candidate_endpoints()

    assert candidates[0] == "https://app.example.test/api/execute"
    assert "https://app.example.test/graphql" in candidates


def test_graphql_mime_type_observation_is_used_even_without_url_hint():
    module = _module(observations=[
        {
            "url": "https://app.example.test/gateway/run",
            "method": "POST",
            "protocol": "http_api",
            "request_content_type": "application/graphql; charset=utf-8",
        },
    ])

    assert module._collect_candidate_endpoints()[0] == (
        "https://app.example.test/gateway/run"
    )


def test_untrusted_out_of_scope_observation_is_rejected():
    module = _module(observations=[
        {
            "url": "https://outside.example.org/private/graphql",
            "protocol": "graphql",
        },
    ])

    candidates = module._collect_candidate_endpoints()

    assert "https://outside.example.org/private/graphql" not in candidates
    assert all(candidate.startswith("https://app.example.test/") for candidate in candidates)


def test_graphql_candidates_are_deduplicated_across_browser_and_js_discovery():
    module = _module(
        observations=[
            {"url": "https://app.example.test/api/execute", "protocol": "graphql"},
        ],
        js_endpoints={"https://app.example.test/api/execute"},
        apis_found={"https://app.example.test/api/execute"},
    )

    candidates = module._collect_candidate_endpoints()

    assert candidates.count("https://app.example.test/api/execute") == 1
