"""Typed API input discovery and payload-routing regression tests."""

import json
import logging
import threading
from types import SimpleNamespace

from scanner.base_module import ScannerModule
from scanner.modules.APIDiscoveryModule import APIDiscoveryModule


class FakeContext:
    def __init__(self):
        self.target_url = "https://api.example.test/"
        self.shared = {"urls_found": set(), "forms_found": []}
        self.calls = []

    def is_in_scope(self, url):
        return url.startswith("https://api.example.test/")

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return SimpleNamespace(status_code=200, text="ok")


def _api_discovery(context):
    module = object.__new__(APIDiscoveryModule)
    module.context = context
    module.logger = logging.getLogger("api-discovery-tests")
    module._data_lock = threading.Lock()
    return module


def _scanner_module(context):
    module = object.__new__(ScannerModule)
    module.context = context
    module.logger = logging.getLogger("api-input-tests")
    return module


def _spec():
    return {
        "openapi": "3.1.0",
        "paths": {
            "/v1/accounts/{accountId}": {
                "parameters": [
                    {
                        "name": "accountId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "default": "acct-1"},
                    }
                ],
                "post": {
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                        {"name": "X-Tenant", "in": "header", "schema": {"type": "string"}},
                        {"name": "session_hint", "in": "cookie", "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "profile": {
                                            "type": "object",
                                            "properties": {
                                                "email": {
                                                    "type": "string",
                                                    "example": "analyst@example.test",
                                                }
                                            },
                                        },
                                        "flags": {
                                            "type": "array",
                                            "items": {"type": "string", "default": "safe"},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                },
            },
            "/v1/import": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/xml": {
                                "schema": {
                                    "type": "object",
                                    "xml": {"name": "ImportRequest"},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "https://outside.example.test/private": {
                "get": {"responses": {"200": {"description": "external"}}}
            },
        },
    }


def test_openapi_parser_extracts_typed_parameters_and_nested_json_schema():
    context = FakeContext()
    module = _api_discovery(context)
    module._parse_api_spec(json.dumps(_spec()), "https://api.example.test/openapi.json", "application/json")

    forms = context.shared["forms_found"]
    json_form = next(item for item in forms if item["url"].endswith("/v1/accounts/{accountId}"))
    xml_form = next(item for item in forms if item["url"].endswith("/v1/import"))

    assert json_form["content_type"] == "json"
    assert json_form["body_content_type"] == "application/json"
    assert json_form["body_template"]["profile"]["email"] == "analyst@example.test"
    assert json_form["body_template"]["flags"] == ["safe"]

    locations = {(item["name"], item["in"]) for item in json_form["inputs"]}
    assert {
        ("accountId", "path"),
        ("q", "query"),
        ("X-Tenant", "header"),
        ("session_hint", "cookie"),
        ("profile.email", "body"),
        ("flags.0", "body"),
    }.issubset(locations)

    assert xml_form["content_type"] == "xml"
    assert xml_form["body_content_type"] == "application/xml"
    assert not any("outside.example.test" in url for url in context.shared["urls_found"])


def test_injection_collector_creates_typed_api_input_points():
    context = FakeContext()
    _api_discovery(context)._parse_api_spec(
        json.dumps(_spec()), "https://api.example.test/openapi.json", "application/json"
    )
    module = _scanner_module(context)

    points = module._collect_injection_points()
    typed = {(point["param"], point["input_location"]) for point in points}

    assert ("accountId", "path") in typed
    assert ("q", "query") in typed
    assert ("X-Tenant", "header") in typed
    assert ("session_hint", "cookie") in typed
    assert ("profile.email", "body") in typed
    assert ("flags.0", "body") in typed
    assert not any(point["context"]["content_type"] == "xml" for point in points)


def test_json_body_payload_preserves_nested_schema_and_unmodified_fields():
    context = FakeContext()
    _api_discovery(context)._parse_api_spec(
        json.dumps(_spec()), "https://api.example.test/openapi.json", "application/json"
    )
    module = _scanner_module(context)
    points = module._collect_injection_points()
    point = next(item for item in points if item["param"] == "profile.email")

    response, test_url = module._send_payload(point, "probe@example.test")

    assert response.status_code == 200
    assert test_url.endswith("/v1/accounts/{accountId}")
    method, url, kwargs = context.calls[-1]
    assert method == "post"
    assert kwargs["json"] == {
        "profile": {"email": "probe@example.test"},
        "flags": ["safe"],
    }
    assert kwargs["headers"]["Content-Type"] == "application/json"


def test_query_path_header_and_cookie_payloads_keep_operation_body():
    context = FakeContext()
    _api_discovery(context)._parse_api_spec(
        json.dumps(_spec()), "https://api.example.test/openapi.json", "application/json"
    )
    module = _scanner_module(context)
    points = module._collect_injection_points()

    query_point = next(item for item in points if item["param"] == "q")
    module._send_payload(query_point, "admin view")
    method, url, kwargs = context.calls[-1]
    assert method == "post"
    assert url.endswith("?q=admin+view")
    assert kwargs["json"]["profile"]["email"] == "analyst@example.test"

    path_point = next(item for item in points if item["param"] == "accountId")
    module._send_payload(path_point, "acct/2")
    assert context.calls[-1][1].endswith("/v1/accounts/acct%2F2")

    header_point = next(item for item in points if item["param"] == "X-Tenant")
    module._send_payload(header_point, "tenant-a")
    assert context.calls[-1][2]["headers"]["X-Tenant"] == "tenant-a"

    cookie_point = next(item for item in points if item["param"] == "session_hint")
    module._send_payload(cookie_point, "session-a")
    assert context.calls[-1][2]["cookies"] == {"session_hint": "session-a"}


def test_normal_html_post_form_preserves_hidden_and_existing_values():
    context = FakeContext()
    context.shared["forms_found"] = [{
        "url": "https://api.example.test/login",
        "method": "post",
        "inputs": [
            {"name": "csrf_token", "type": "hidden", "value": "csrf-fixture"},
            {"name": "username", "type": "text", "value": "existing-user"},
            {"name": "password", "type": "password", "value": ""},
        ],
    }]
    module = _scanner_module(context)
    point = next(item for item in module._collect_injection_points() if item["param"] == "password")

    module._send_payload(point, "test-password")
    kwargs = context.calls[-1][2]
    assert kwargs["data"] == {
        "csrf_token": "csrf-fixture",
        "username": "existing-user",
        "password": "test-password",
    }
