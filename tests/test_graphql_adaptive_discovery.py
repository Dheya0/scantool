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


def test_read_only_introspection_records_bounded_non_sensitive_schema_metadata():
    import json

    class Response:
        status_code = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, body):
            self.text = json.dumps(body)

    class Context:
        remaining_scan_seconds = 60
        options = {"assessment_mode": "adaptive"}

        def __init__(self):
            self.shared = {}
            self.findings = []

        def get_shared_data(self, key, default=None):
            return self.shared.get(key, default)

        def set_shared_data(self, key, value):
            self.shared[key] = value

        def add_vulnerability(self, **finding):
            self.findings.append(finding)

    context = Context()
    module = GraphQLSecurityModule.__new__(GraphQLSecurityModule)
    module.context = context
    module.logger = logging.getLogger("graphql-schema-inventory-test")
    module._collect_candidate_endpoints = lambda: ["https://app.example.test/api/execute"]

    schema_body = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "subscriptionType": {"name": "Subscription"},
                "types": [
                    {
                        "name": "Query", "kind": "OBJECT",
                        "fields": [{"name": "getAccount"}, {"name": "searchAccounts"}],
                    },
                    {
                        "name": "Account", "kind": "OBJECT",
                        "fields": [
                            {"name": "id"},
                            {"name": "displayName"},
                            {"name": "passwordHash"},
                        ],
                    },
                    {"name": "String", "kind": "SCALAR", "fields": None},
                ],
            }
        }
    }

    def fake_post(endpoint, query):
        if "__typename" in query:
            return Response({"data": {"__typename": "Query"}})
        if "__schema" in query:
            return Response(schema_body)
        return Response({"errors": [{"message": "Unknown field"}]})

    module._post_query = fake_post
    module._run_adaptive_read_only_checks()

    inventory = context.shared["graphql_schema_inventory"]
    assert len(inventory) == 1
    record = inventory[0]
    assert record["root_types"] == {
        "queryType": "Query",
        "mutationType": "Mutation",
        "subscriptionType": "Subscription",
    }
    account = next(item for item in record["types"] if item["name"] == "Account")
    assert account["fields"] == ["id", "displayName"]
    serialized = json.dumps(inventory, ensure_ascii=False)
    assert "passwordHash" not in serialized
    assert "schema_query" not in serialized
    assert context.shared["graphql_adaptive_summary"]["schema_fields_discovered"] >= 4
