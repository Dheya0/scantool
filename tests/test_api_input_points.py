"""Typed API input discovery and payload-routing regression tests."""

import json
import logging
import threading

import pytest
from types import SimpleNamespace

from scanner.base_module import ScannerModule
from scanner.modules.APIDiscoveryModule import APIDiscoveryModule


class FakeContext:
    def __init__(self):
        self.target_url = "https://api.example.test/"
        self.shared = {"urls_found": set(), "forms_found": []}
        self.calls = []
        self.findings = []

    def is_in_scope(self, url):
        return url.startswith("https://api.example.test/")

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        if urls:
            self.shared.setdefault("urls_found", set()).update(urls)
        if forms:
            existing = self.shared.setdefault("forms_found", [])
            for form in forms:
                if form not in existing:
                    existing.append(form)

    def add_vulnerability(self, **finding):
        self.findings.append(finding)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return SimpleNamespace(status_code=200, text="ok")


class FakeContractResponse:
    def __init__(self, text, content_type="application/json"):
        self._text = text
        self.headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(text.encode("utf-8"))),
        }
        self.encoding = "utf-8"
        self.status_code = 200
        self.closed = False

    @property
    def text(self):
        return self._text

    def iter_content(self, chunk_size=8192):
        body = self._text.encode("utf-8")
        for index in range(0, len(body), chunk_size):
            yield body[index:index + chunk_size]

    def close(self):
        self.closed = True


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
                        {"name": "Authorization", "in": "header", "example": "Bearer must-not-be-stored",
                         "schema": {"type": "string", "example": "Bearer schema-secret"}},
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
                                                },
                                                "password": {
                                                    "type": "string",
                                                    "example": "must-not-be-stored",
                                                },
                                                "access_token": {
                                                    "type": "string",
                                                    "default": "secret-access-token",
                                                }
                                            },
                                        },
                                        "flags": {
                                            "type": "array",
                                            "items": {"type": "string", "default": "safe"},
                                        },
                                        "credentials": {
                                            "type": "object",
                                            "example": {
                                                "username": "private-user",
                                                "accessToken": "private-parent-example-token",
                                            },
                                            "properties": {
                                                "username": {"type": "string", "example": "private-user"},
                                                "accessToken": {"type": "string", "example": "private-token"},
                                            },
                                        },
                                        "tokens": {
                                            "type": "array",
                                            "default": ["private-array-token"],
                                            "items": {"type": "string", "example": "private-item-token"},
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
    assert json_form["body_template"]["profile"]["email"] == ""
    assert json_form["body_template"]["profile"]["password"] == ""
    assert json_form["body_template"]["profile"]["access_token"] == ""
    assert json_form["body_template"]["credentials"] == {
        "username": "",
        "accessToken": "",
    }
    assert json_form["body_template"]["tokens"] == [""]
    assert json_form["body_template"]["flags"] == ["esscan-test"]

    locations = {(item["name"], item["in"]) for item in json_form["inputs"]}
    assert {
        ("accountId", "path"),
        ("q", "query"),
        ("X-Tenant", "header"),
        ("Authorization", "header"),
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
    assert ("Authorization", "header") in typed
    assert ("profile.email", "body") in typed
    assert ("profile.password", "body") in typed
    assert ("profile.access_token", "body") in typed
    assert ("credentials.username", "body") in typed
    assert ("credentials.accessToken", "body") in typed
    assert ("tokens.0", "body") in typed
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
        "profile": {"email": "probe@example.test", "password": "", "access_token": ""},
        "flags": ["esscan-test"],
        "credentials": {"username": "", "accessToken": ""},
        "tokens": [""],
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
    assert kwargs["json"]["profile"]["email"] == ""
    assert kwargs["json"]["profile"]["password"] == ""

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



def test_openapi_contract_inventory_records_scoped_paths_and_methods():
    context = FakeContext()
    _api_discovery(context)._parse_api_spec(
        json.dumps(_spec()),
        "https://api.example.test/openapi.json",
        "application/json",
    )

    inventory = context.shared["openapi_contract_inventory"]
    assert len(inventory) == 1
    record = inventory[0]
    assert record["kind"] == "openapi"
    assert record["document_url"] == "https://api.example.test/openapi.json"
    assert record["path_count"] == 3
    assert record["operation_count"] == 2
    assert set(record["methods"]) == {"POST"}
    assert record["remote_references_fetched"] == 0



def test_api_path_checker_does_not_misclassify_arbitrary_json_as_openapi():
    context = FakeContext()
    context.make_request = lambda *args, **kwargs: SimpleNamespace(
        status_code=200,
        text='{"users":[{"id":1}],"message":"ok"}',
        headers={"Content-Type": "application/json"},
    )

    _api_discovery(context)._check_api_path("https://api.example.test/data.json")

    assert context.findings == []
    assert context.shared.get("openapi_contract_inventory", []) == []


def test_api_path_checker_validates_openapi_shape_and_inventories_without_vulnerability():
    context = FakeContext()
    context.make_request = lambda *args, **kwargs: SimpleNamespace(
        status_code=200,
        text=json.dumps(_spec()),
        headers={"Content-Type": "application/json"},
    )

    _api_discovery(context)._check_api_path("https://api.example.test/openapi.json")

    assert context.findings == []
    inventory = context.shared["openapi_contract_inventory"]
    assert inventory[0]["kind"] == "openapi"
    assert inventory[0]["path_count"] == 3


def test_openapi_shape_requires_version_and_paths_dictionary():
    module = _api_discovery(FakeContext())
    assert module._is_openapi_document({"openapi": "3.1.0", "paths": {}})
    assert module._is_openapi_document({"swagger": "2.0", "paths": {}})
    assert not module._is_openapi_document({"openapi": "3.1.0", "paths": []})
    assert not module._is_openapi_document({"paths": {"/users": {}}})
    assert not module._is_openapi_document({"openapi": "2.0", "paths": {}})



def test_api_checker_uses_bounded_stream_and_closes_response():
    context = FakeContext()
    response = FakeContractResponse(json.dumps(_spec()))
    context.make_request = lambda *args, **kwargs: response

    _api_discovery(context)._check_api_path("https://api.example.test/openapi.json")

    assert response.closed is True
    assert context.shared["openapi_contract_inventory"][0]["kind"] == "openapi"


def test_api_checker_rejects_oversized_contract_without_parsing():
    context = FakeContext()
    module = _api_discovery(context)
    module.MAX_SPEC_BYTES = 32
    response = FakeContractResponse(json.dumps(_spec()))
    context.make_request = lambda *args, **kwargs: response

    module._check_api_path("https://api.example.test/openapi.json")

    assert response.closed is True
    assert context.shared.get("openapi_contract_inventory", []) == []
    assert context.findings == []



def test_sensitive_openapi_parameter_examples_are_not_persisted():
    context = FakeContext()
    module = _api_discovery(context)
    module._parse_api_spec(
        json.dumps(_spec()),
        "https://api.example.test/openapi.json",
        "application/json",
    )

    form = next(item for item in context.shared["forms_found"] if item["url"].endswith("/v1/accounts/{accountId}"))
    authorization = next(item for item in form["inputs"] if item["name"] == "Authorization")
    assert authorization["value"] == ""
    serialized = repr(context.shared["forms_found"])
    assert "Bearer must-not-be-stored" not in serialized
    assert "Bearer schema-secret" not in serialized
    assert "must-not-be-stored" not in serialized
    assert "secret-access-token" not in serialized
    assert "private-parent-example-token" not in serialized
    assert "private-token" not in serialized
    assert "private-array-token" not in serialized
    assert "private-item-token" not in serialized
    assert "private-user" not in serialized


def test_nested_json_input_path_rejects_unbounded_array_growth():
    import pytest

    body = {"items": []}
    with pytest.raises(ValueError, match="JSON input path"):
        ScannerModule._set_nested_value(
            body, ["items", 10**9, "name"], "synthetic"
        )
    assert body == {"items": []}


@pytest.mark.parametrize("bad_index", [-1, 33, "999999999", True])
def test_nested_json_input_path_rejects_invalid_array_indexes(bad_index):
    import pytest

    body = {"items": []}
    with pytest.raises(ValueError):
        ScannerModule._set_nested_value(
            body, ["items", bad_index, "name"], "synthetic"
        )
    assert body == {"items": []}


def test_nested_json_input_path_bounds_depth_and_preserves_valid_arrays():
    import pytest

    body = {}
    ScannerModule._set_nested_value(
        body, ["items", 0, "details", "name"], "synthetic"
    )
    assert body == {"items": [{"details": {"name": "synthetic"}}]}

    with pytest.raises(ValueError, match="between 1 and 16"):
        ScannerModule._set_nested_value(body, ["a"] * 17, "blocked")
