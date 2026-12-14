"""Tests for bounded API-contract checks and explicit synthetic BOLA fixtures."""

import json
from types import SimpleNamespace

from scanner.modules.APIContractSecurityModule import (
    APIContractSecurityModule,
    _schema_value_sha256,
    _validate_json_schema,
)


class _Cookies:
    def __init__(self):
        self.values = {}

    def set(self, name, value, **_kwargs):
        self.values[str(name)] = str(value)


class _Session:
    def __init__(self):
        self.cookies = _Cookies()
        self.headers = {}
        self.closed = False

    def close(self):
        self.closed = True


class _Response:
    def __init__(self, status=200, body='{"id":1}', content_type="application/json"):
        self.status_code = status
        self.text = body
        self.headers = {"Content-Type": content_type}
        self.closed = False

    def close(self):
        self.closed = True


class _Context:
    def __init__(self, forms, options=None, response_factory=None, bola_foreign_access=False):
        self.target_url = "https://api.example.test/"
        self.options = options or {}
        self.remaining_scan_seconds = 300
        self.forms = forms
        self.calls = []
        self.findings = []
        self.response_factory = response_factory
        self.bola_foreign_access = bola_foreign_access
        self.shared = {}

    def snapshot_shared_data(self, key, default=None):
        return list(self.forms) if key == "forms_found" else default

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, _url):
        return True

    def make_request(self, method, url, **kwargs):
        self.calls.append(("primary", method, url, kwargs))
        if self.response_factory:
            return self.response_factory("primary", method, url, kwargs)
        return _Response()

    def create_scoped_session(self):
        return _Session()

    def make_scoped_session_request(self, session, method, url, **kwargs):
        identity = session.cookies.values.get("identity", "")
        self.calls.append(("scoped:" + identity, method, url, kwargs))
        if self.response_factory and not identity:
            return self.response_factory("anonymous", method, url, kwargs)
        if "owner_marker" in url or url.endswith("/resources/fixture-001"):
            if identity == "primary":
                return _Response(200, '{"marker":"SYNTHETIC-OWNER-MARKER-123"}')
            if self.bola_foreign_access:
                return _Response(200, '{"marker":"SYNTHETIC-OWNER-MARKER-123"}')
            return _Response(403, '{"error":"forbidden"}')
        return _Response(401, '{"error":"unauthorized"}')

    def add_vulnerability(self, **kwargs):
        self.findings.append(kwargs)


def _form(
    *,
    url="https://api.example.test/v1/search",
    method="GET",
    parameters=None,
    responses=None,
    security_required=False,
    request_body=None,
    operation_id="searchRecords",
):
    contract = {
        "kind": "openapi",
        "version": "3.1.0",
        "document_url": "https://api.example.test/openapi.json",
        "path_template": "/v1/search",
        "method": method,
        "operation_id": operation_id,
        "parameters": parameters or [],
        "request_body": request_body or {"required": False, "content": []},
        "responses": responses or {
            "200": {
                "content": [{
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": {"type": "integer"}},
                    },
                }]
            }
        },
        "security_required": security_required,
        "security_schemes": ["BearerAuth"] if security_required else [],
        "security_types": ["http"] if security_required else [],
        "read_only": method == "GET",
    }
    return {
        "url": url,
        "method": method.lower(),
        "source": "openapi",
        "inputs": [],
        "api_contract": contract,
        "body_template": {},
    }


def test_response_schema_type_mismatch_is_reported_without_retaining_body():
    context = _Context(
        [_form()],
        response_factory=lambda *_args: _Response(200, '{"id":"not-an-integer"}'),
    )
    module = APIContractSecurityModule(context)

    module.run()

    assert len(context.calls) == 1
    assert context.calls[0][3].get("stream") is True
    assert any(
        finding["name"] == "OpenAPI Response Contract Mismatch"
        and "response_type_mismatch:id" in finding["evidence"]["contract_violation_codes"]
        for finding in context.findings
    )
    assert "not-an-integer" not in str(context.findings)
    assert context.shared["api_security_summary"]["response_contracts_checked"] == 1


def test_required_query_and_primitive_type_validation_probes_are_bounded():
    parameters = [
        {
            "name": "recordId",
            "in": "query",
            "required": True,
            "schema": {"type": "integer"},
        }
    ]
    context = _Context(
        [_form(parameters=parameters)],
        response_factory=lambda _identity, _method, _url, _kwargs: _Response(
            200, '{"id":1}'
        ),
    )
    module = APIContractSecurityModule(context)

    module.run()

    names = {finding["name"] for finding in context.findings}
    assert "OpenAPI Required Parameter Accepted When Omitted" in names
    assert "OpenAPI Parameter Type Validation Candidate" in names
    assert len(context.calls) == 3
    assert all(call[1] == "GET" for call in context.calls)
    assert context.shared["api_security_summary"]["request_contract_probes"] == 2


def test_undocumented_success_status_is_flagged_as_contract_drift():
    context = _Context(
        [_form()],
        response_factory=lambda *_args: _Response(201, '{"id":1}'),
    )
    APIContractSecurityModule(context).run()

    finding = next(
        item for item in context.findings
        if item["name"] == "OpenAPI Response Contract Mismatch"
    )
    assert "undocumented_success_status" in finding["evidence"]["contract_violation_codes"]


def test_security_requirement_is_checked_with_a_fresh_unauthenticated_session():
    calls = []

    def response_factory(identity, _method, _url, _kwargs):
        calls.append(identity)
        return _Response(200, '{"id":1}')

    context = _Context(
        [_form(security_required=True)],
        options={"cookies": [{"name": "sid", "value": "private"}]},
        response_factory=response_factory,
    )
    APIContractSecurityModule(context).run()

    assert calls == ["primary", "anonymous"]
    assert any(
        finding["name"] == "OpenAPI Authentication Requirement Mismatch Candidate"
        for finding in context.findings
    )


def test_write_operations_are_never_active_probed_but_privileged_fields_are_reviewed():
    form = _form(
        url="https://api.example.test/v1/users",
        method="POST",
        operation_id="updateUser",
        request_body={
            "required": True,
            "content": [{
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "properties": {
                        "displayName": {"type": "string"},
                        "role": {"type": "string"},
                        "isAdmin": {"type": "boolean"},
                    },
                },
            }],
        },
    )
    context = _Context([form])
    APIContractSecurityModule(context).run()

    assert context.calls == []
    assert any(
        finding["name"] == "API Writable Privileged Property Review Candidate"
        and finding["evidence"]["active_mass_assignment_probe_performed"] is False
        for finding in context.findings
    )
    assert context.shared["api_security_summary"]["state_changing_requests_sent"] is False


def test_path_templates_and_out_of_scope_operations_are_not_requested():
    template_form = _form(url="https://api.example.test/v1/users/{userId}")
    context = _Context([template_form])
    APIContractSecurityModule(context).run()

    assert context.calls == []
    assert context.shared["api_security_summary"]["operations_skipped"] == 1


def test_bola_requires_two_distinct_sessions_explicit_consent_and_synthetic_fixture():
    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "operation_id": "getRecord",
        "synthetic": True,
    }
    options = {
        "api_bola_test_authorized": True,
        "api_bola_synthetic_records_confirmed": True,
        "api_bola_test_resources": [fixture],
        "cookies": [{"name": "identity", "value": "primary"}],
        "victim_cookies": [{"name": "identity", "value": "secondary"}],
    }
    context = _Context(
        [_form(url="https://api.example.test/v1/resources/{recordId}", operation_id="getRecord")],
        options=options,
        bola_foreign_access=True,
    )
    # The concrete synthetic resource is resolved against the discovered
    # single-segment OpenAPI path template; it is never guessed or enumerated.
    APIContractSecurityModule(context).run()

    assert context.shared["api_security_summary"]["bola_verified"] == 1, context.shared["api_security_summary"]
    finding = next(
        item for item in context.findings
        if item["name"].startswith("Broken Object-Level Authorization")
    )
    assert finding["evidence"]["foreign_marker_observed"] is True
    assert finding["evidence"]["owner_marker_sha256"]
    assert "SYNTHETIC-OWNER-MARKER-123" not in str(context.findings)
    assert all(call[1] == "GET" for call in context.calls)


def test_bola_fixtures_are_not_executed_without_explicit_authorization():
    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "operation_id": "getRecord",
        "synthetic": True,
    }
    context = _Context(
        [_form(url=fixture["url"], operation_id="getRecord")],
        options={
            "api_bola_test_resources": [fixture],
            "cookies": [{"name": "identity", "value": "primary"}],
            "victim_cookies": [{"name": "identity", "value": "secondary"}],
        },
    )
    APIContractSecurityModule(context).run()

    assert context.shared["api_security_summary"]["bola_not_tested"] == 1
    assert not any(call[0] in {"scoped:primary", "scoped:secondary"} for call in context.calls)


def test_json_schema_validator_checks_enum_patterns_bounds_composition_and_properties():
    enum_hash = _schema_value_sha256("active")
    schema = {
        "type": "object",
        "required": ["id", "status"],
        "additionalProperties": False,
        "properties": {
            "id": {"type": "integer", "minimum": 10, "multipleOf": 2},
            "status": {"type": "string", "enum_value_sha256": [enum_hash]},
            "code": {"type": "string", "minLength": 4, "maxLength": 6, "pattern": "^[A-Z]+$"},
            "items": {"type": "array", "minItems": 2, "uniqueItems": True},
        },
    }
    errors = _validate_json_schema({
        "id": 3,
        "status": "inactive",
        "code": "lowercase-value",
        "items": [1, 1],
        "unexpected": True,
    }, schema)

    assert "response_minimum_violation:id" in errors
    assert "response_multiple_of_violation:id" in errors
    assert "response_enum_violation:status" in errors
    assert "response_max_length_violation:code" in errors
    assert "response_pattern_violation:code" in errors
    assert "response_unique_items_violation:items" in errors
    assert "response_additional_property_not_allowed:unexpected" in errors


def test_json_schema_validator_rejects_null_when_not_nullable_and_accepts_nullable():
    assert "response_type_mismatch:value" in _validate_json_schema(
        None, {"type": "string"}, ("value",)
    )
    assert _validate_json_schema(
        None, {"type": "string", "nullable": True}, ("value",)
    ) == []


def test_json_schema_validator_enforces_oneof_and_anyof_composition():
    one_of = {
        "oneOf": [
            {"type": "integer", "minimum": 1},
            {"type": "integer", "maximum": 10},
        ]
    }
    any_of = {
        "anyOf": [
            {"type": "string", "pattern": "^a"},
            {"type": "integer"},
        ]
    }
    assert "response_one_of_violation:" in _validate_json_schema(5, one_of)
    assert "response_any_of_violation:" in _validate_json_schema(False, any_of)


def test_bopla_fixture_detects_only_operator_declared_restricted_properties():
    class BOPLAContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append((identity, method, url, kwargs))
            if identity == "primary":
                return _Response(200, json.dumps({
                    "marker": "SYNTHETIC-OWNER-MARKER-123",
                    "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
                    "salary": 80000,
                    "profile": {"ssn": "synthetic-ssn-only"},
                }))
            return _Response(200, json.dumps({
                "marker": "public-record-marker",
                "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
                "salary": 80000,
                "profile": {"ssn": "synthetic-ssn-only"},
            }))

    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
        "operation_id": "getRecord",
        "restricted_property_names": ["salary", "ssn"],
        "synthetic": True,
    }
    options = {
        "api_bola_test_authorized": True,
        "api_bola_synthetic_records_confirmed": True,
        "api_bola_test_resources": [fixture],
        "cookies": [{"name": "identity", "value": "primary"}],
        "victim_cookies": [{"name": "identity", "value": "secondary"}],
    }
    context = BOPLAContext(
        [_form(url="https://api.example.test/v1/resources/{resourceId}", operation_id="getRecord")],
        options=options,
    )
    APIContractSecurityModule(context).run()

    diagnostic = context.shared["api_security_summary"]
    assert diagnostic["bola_fixtures_configured"] == 1
    assert len([call for call in context.calls if call[0] in {"primary", "secondary"}]) == 2

    assert context.shared["api_security_summary"]["bopla_verified"] == 1, {
        "summary": context.shared.get("api_security_summary"),
        "fixture_count": len(context.options.get("api_bola_test_resources", [])),
        "authorization_flags": {
            key: context.options.get(key)
            for key in ("api_bola_test_authorized", "api_bola_synthetic_records_confirmed")
        },
        "identity_cookie_counts": {
            "primary": len(context.options.get("cookies", [])),
            "secondary": len(context.options.get("victim_cookies", [])),
        },
        "scoped_calls": [call[0] for call in context.calls if call[0] in {"scoped:primary", "scoped:secondary"}],
    }
    finding = next(
        item for item in context.findings
        if item["name"].startswith("Broken Object Property Level Authorization")
    )
    assert finding["evidence"]["foreign_restricted_property_paths"] == ["profile.ssn", "salary"]
    assert finding["evidence"]["same_synthetic_resource_observed"] is True
    assert finding["evidence"]["shared_resource_marker_sha256"]
    assert finding["evidence"]["restricted_property_values_persisted"] is False
    assert "synthetic-ssn-only" not in str(context.findings)
    assert "80000" not in str(context.findings)



def test_bopla_is_not_verified_when_second_identity_gets_a_different_resource():
    class DifferentResourceContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append((identity, method, url, kwargs))
            if identity == "primary":
                return _Response(200, json.dumps({
                    "marker": "SYNTHETIC-OWNER-MARKER-123",
                    "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
                    "salary": 80000,
                }))
            return _Response(200, json.dumps({
                "marker": "another-record",
                "resource_marker": "SYNTHETIC-OTHER-RESOURCE-999",
                "salary": 80000,
            }))

    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
        "operation_id": "getRecord",
        "restricted_property_names": ["salary"],
        "synthetic": True,
    }
    options = {
        "api_bola_test_authorized": True,
        "api_bola_synthetic_records_confirmed": True,
        "api_bola_test_resources": [fixture],
        "cookies": [{"name": "identity", "value": "primary"}],
        "victim_cookies": [{"name": "identity", "value": "secondary"}],
    }
    context = DifferentResourceContext(
        [_form(url="https://api.example.test/v1/resources/{resourceId}", operation_id="getRecord")],
        options=options,
    )

    APIContractSecurityModule(context).run()

    summary = context.shared["api_security_summary"]
    assert summary["bopla_verified"] == 0
    assert summary["bopla_not_tested"] == 1
    assert summary["bopla_not_tested_reasons"] == {
        "shared_synthetic_resource_marker_not_observed": 1
    }, {
        "summary": summary,
        "fixture_count": len(context.options.get("api_bola_test_resources", [])),
        "authorization_flags": {
            key: context.options.get(key)
            for key in ("api_bola_test_authorized", "api_bola_synthetic_records_confirmed")
        },
        "identity_cookie_counts": {
            "primary": len(context.options.get("cookies", [])),
            "secondary": len(context.options.get("victim_cookies", [])),
        },
        "scoped_calls": [call[0] for call in context.calls if call[0] in {"scoped:primary", "scoped:secondary"}],
    }
    assert not any(
        item["name"].startswith("Broken Object Property Level Authorization")
        for item in context.findings
    )


def test_bopla_fixture_without_shared_marker_is_reported_not_tested():
    class MissingResourceMarkerContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append((identity, method, url, kwargs))
            if identity == "primary":
                return _Response(200, json.dumps({
                    "marker": "SYNTHETIC-OWNER-MARKER-123",
                    "salary": 80000,
                }))
            return _Response(200, json.dumps({
                "marker": "public-record-marker",
                "salary": 80000,
            }))

    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "operation_id": "getRecord",
        "restricted_property_names": ["salary"],
        "synthetic": True,
    }
    options = {
        "api_bola_test_authorized": True,
        "api_bola_synthetic_records_confirmed": True,
        "api_bola_test_resources": [fixture],
        "cookies": [{"name": "identity", "value": "primary"}],
        "victim_cookies": [{"name": "identity", "value": "secondary"}],
    }
    context = MissingResourceMarkerContext(
        [_form(url="https://api.example.test/v1/resources/{resourceId}", operation_id="getRecord")],
        options=options,
    )

    APIContractSecurityModule(context).run()

    summary = context.shared["api_security_summary"]
    assert summary["bopla_verified"] == 0
    assert summary["bopla_not_tested"] == 1
    assert summary["bopla_not_tested_reasons"] == {
        "shared_synthetic_resource_marker_required": 1
    }
    assert not any(
        item["name"].startswith("Broken Object Property Level Authorization")
        for item in context.findings
    )


def test_multi_role_authorization_matrix_checks_each_identity_against_declared_synthetic_policy():
    class MatrixContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append(("matrix:" + identity, method, url, kwargs))
            if identity == "admin-cookie":
                return _Response(200, json.dumps({
                    "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-001",
                    "display_name": "Synthetic catalog record",
                }))
            if identity == "user-cookie":
                return _Response(403, '{"error":"forbidden"}')
            return _Response(200, json.dumps({
                "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-001",
                "display_name": "Synthetic catalog record",
            }))

    identities = [
        {"identity_id": "administrator", "role": "admin",
         "cookies": [{"name": "identity", "value": "admin-cookie"}]},
        {"identity_id": "standard-user", "role": "user",
         "cookies": [{"name": "identity", "value": "user-cookie"}]},
        {"identity_id": "guest-user", "role": "guest",
         "cookies": [{"name": "identity", "value": "guest-cookie"}]},
    ]
    fixture = {
        "url": "https://api.example.test/v1/catalog/synthetic-001",
        "operation_id": "getCatalogItem",
        "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-001",
        "expected_access_by_role": {
            "admin": "allow",
            "user": "deny",
            "guest": "deny",
        },
        "synthetic": True,
    }
    options = {
        "api_authorization_matrix_authorized": True,
        "api_authorization_matrix_synthetic_records_confirmed": True,
        "api_authorization_test_identities": identities,
        "api_authorization_matrix_fixtures": [fixture],
    }
    context = MatrixContext(
        [_form(url="https://api.example.test/v1/catalog/{itemId}", operation_id="getCatalogItem")],
        options=options,
    )

    APIContractSecurityModule(context).run()

    summary = context.shared["api_security_summary"]
    assert summary["authorization_matrix_identities_configured"] == 3
    assert summary["authorization_matrix_roles_configured"] == 3
    assert summary["authorization_matrix_cells_tested"] == 3
    assert summary["authorization_matrix_cells_passed"] == 2
    assert summary["authorization_matrix_violations"] == 1
    assert summary["authorization_matrix_unexpected_denials"] == 0
    assert all(call[1] == "GET" for call in context.calls)
    assert len(context.shared["authorization_matrix_cells"]) == 3
    assert {
        (cell["role"], cell["outcome"])
        for cell in context.shared["authorization_matrix_cells"]
    } == {
        ("admin", "passed"),
        ("user", "passed"),
        ("guest", "verified_violation"),
    }
    finding = next(
        item for item in context.findings
        if item["name"] == "Multi-Role Authorization Policy Violation (Synthetic Resource)"
    )
    assert finding["evidence"]["role"] == "guest"
    serialized = repr({
        "findings": context.findings,
        "shared": context.shared,
    })
    assert "admin-cookie" not in serialized
    assert "user-cookie" not in serialized
    assert "guest-cookie" not in serialized
    assert "SYNTHETIC-MATRIX-RESOURCE-001" not in serialized


def test_multi_role_matrix_executes_bearer_and_anonymous_identities():
    class HeaderIdentityContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            authorization = session.headers.get("Authorization", "")
            self.calls.append(("matrix:" + ("bearer" if authorization else "anonymous"), method, url, kwargs))
            if authorization == "Bearer SYNTHETIC-ADMIN-TOKEN":
                return _Response(200, '{"resource_marker":"SYNTHETIC-MATRIX-RESOURCE-002"}')
            return _Response(403, '{"error":"forbidden"}')

    options = {
        "api_authorization_matrix_authorized": True,
        "api_authorization_matrix_synthetic_records_confirmed": True,
        "api_authorization_test_identities": [
            {
                "identity_id": "api-administrator",
                "role": "admin",
                "headers": {"Authorization": "Bearer SYNTHETIC-ADMIN-TOKEN"},
            },
            {
                "identity_id": "anonymous-client",
                "role": "anonymous",
                "anonymous": True,
            },
        ],
        "api_authorization_matrix_fixtures": [{
            "url": "https://api.example.test/v1/catalog/synthetic-002",
            "operation_id": "getCatalogItem",
            "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-002",
            "expected_access_by_role": {"admin": "allow", "anonymous": "deny"},
            "synthetic": True,
        }],
    }
    context = HeaderIdentityContext(
        [_form(url="https://api.example.test/v1/catalog/{itemId}", operation_id="getCatalogItem")],
        options=options,
    )

    APIContractSecurityModule(context).run()

    summary = context.shared["api_security_summary"]
    assert summary["authorization_matrix_identities_configured"] == 2
    assert summary["authorization_matrix_roles_configured"] == 2
    assert summary["authorization_matrix_cells_tested"] == 2
    assert summary["authorization_matrix_cells_passed"] == 2
    assert summary["authorization_matrix_violations"] == 0
    assert {
        call[0] for call in context.calls if call[0].startswith("matrix:")
    } == {"matrix:bearer", "matrix:anonymous"}
    assert all(call[1] == "GET" for call in context.calls)
    assert "SYNTHETIC-ADMIN-TOKEN" not in repr(context.shared)
    assert "SYNTHETIC-ADMIN-TOKEN" not in repr(context.findings)


def test_multi_role_matrix_does_not_treat_http_200_without_owner_marker_as_a_denial_proof():
    class InconclusiveMatrixContext(_Context):
        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append(("matrix:" + identity, method, url, kwargs))
            if identity == "admin-cookie":
                return _Response(200, '{"resource_marker":"SYNTHETIC-MATRIX-RESOURCE-001"}')
            # HTTP 200 alone does not establish a successful denial.
            return _Response(200, '{"message":"not available"}')

    options = {
        "api_authorization_matrix_authorized": True,
        "api_authorization_matrix_synthetic_records_confirmed": True,
        "api_authorization_test_identities": [
            {"identity_id": "administrator", "role": "admin",
             "cookies": [{"name": "identity", "value": "admin-cookie"}]},
            {"identity_id": "standard-user", "role": "user",
             "cookies": [{"name": "identity", "value": "user-cookie"}]},
        ],
        "api_authorization_matrix_fixtures": [{
            "url": "https://api.example.test/v1/catalog/synthetic-001",
            "operation_id": "getCatalogItem",
            "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-001",
            "expected_access_by_role": {"admin": "allow", "user": "deny"},
            "synthetic": True,
        }],
    }
    context = InconclusiveMatrixContext(
        [_form(url="https://api.example.test/v1/catalog/{itemId}", operation_id="getCatalogItem")],
        options=options,
    )

    APIContractSecurityModule(context).run()

    summary = context.shared["api_security_summary"]
    cells = context.shared["authorization_matrix_cells"]
    assert summary["authorization_matrix_cells_tested"] == 2
    assert summary["authorization_matrix_cells_passed"] == 1
    assert summary["authorization_matrix_violations"] == 0
    assert summary["authorization_matrix_cells_inconclusive"] == 1
    assert summary["authorization_matrix_not_tested"] == 0
    assert summary["authorization_matrix_inconclusive_reasons"] == {
        "deny_policy_not_proven_by_http_status_and_allowed_identity": 1
    }
    assert {cell["role"]: cell["outcome"] for cell in cells} == {
        "admin": "passed",
        "user": "inconclusive",
    }
    assert not any(item["name"] == "Multi-Role Authorization Policy Violation (Synthetic Resource)"
                   for item in context.findings)


def test_multi_role_authorization_matrix_is_not_run_without_both_explicit_consents():
    fixture = {
        "url": "https://api.example.test/v1/catalog/synthetic-001",
        "operation_id": "getCatalogItem",
        "resource_marker": "SYNTHETIC-MATRIX-RESOURCE-001",
        "expected_access_by_role": {"admin": "allow", "user": "deny"},
        "synthetic": True,
    }
    context = _Context(
        [_form(url="https://api.example.test/v1/catalog/{itemId}", operation_id="getCatalogItem")],
        options={
            "api_authorization_test_identities": [
                {"identity_id": "admin", "role": "admin", "cookies": [{"name": "sid", "value": "a"}]},
                {"identity_id": "user", "role": "user", "cookies": [{"name": "sid", "value": "b"}]},
            ],
            "api_authorization_matrix_fixtures": [fixture],
        },
    )

    APIContractSecurityModule(context).run()

    assert context.calls == []
    summary = context.shared["api_security_summary"]
    assert summary["authorization_matrix_cells_tested"] == 0
    assert summary["authorization_matrix_not_tested"] == 1
    assert summary["authorization_matrix_not_tested_reasons"] == {
        "explicit_multi_role_consent_distinct_identities_and_synthetic_fixtures_required": 1
    }


def test_contract_engine_never_uses_methods_other_than_get():
    context = _Context([_form(method="DELETE")])
    APIContractSecurityModule(context).run()

    assert context.calls == []
    assert context.shared["api_security_summary"]["operations_tested"] == 0



class _StreamingResponse:
    def __init__(self, chunks, status=200, content_length=None):
        self.chunks = list(chunks)
        self.status_code = status
        self.headers = {"Content-Type": "application/json"}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)
        self.encoding = "utf-8"
        self.closed = False
        self.iterations = 0

    def iter_content(self, chunk_size=8192):
        self.chunk_size = chunk_size
        for chunk in self.chunks:
            self.iterations += 1
            yield chunk

    @property
    def text(self):
        raise AssertionError("API contract engine must not materialize a streamed response body")

    def close(self):
        self.closed = True


def test_api_contract_response_reader_streams_and_closes_within_the_evidence_limit():
    response = _StreamingResponse([b'{"id":', b'1}'])

    body = APIContractSecurityModule._read_bounded_response_text(response, 64)

    assert body == '{"id":1}'
    assert response.chunk_size == 8192
    assert response.closed is True


def test_api_contract_response_reader_stops_on_overflow_and_closes_response():
    response = _StreamingResponse([b"12345", b"67890", b"must-not-be-read"])

    body = APIContractSecurityModule._read_bounded_response_text(response, 8)

    assert body is None
    assert response.iterations == 2
    assert response.closed is True


def test_api_contract_response_reader_rejects_oversized_declared_length_before_reading():
    response = _StreamingResponse([b'{"id":1}'], content_length=100)

    body = APIContractSecurityModule._read_bounded_response_text(response, 8)

    assert body is None
    assert response.iterations == 0
    assert response.closed is True



def test_bola_closes_remaining_stream_when_one_identity_request_is_unavailable():
    class PartialBOLAContext(_Context):
        def __init__(self, forms, options=None):
            super().__init__(forms, options=options)
            self.foreign_response = _Response(403, '{"error":"forbidden"}')

        def make_scoped_session_request(self, session, method, url, **kwargs):
            identity = session.cookies.values.get("identity", "")
            self.calls.append(("scoped:" + identity, method, url, kwargs))
            if identity == "primary":
                return None
            return self.foreign_response

    fixture = {
        "url": "https://api.example.test/v1/resources/fixture-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "operation_id": "getRecord",
        "synthetic": True,
    }
    context = PartialBOLAContext(
        [_form(url="https://api.example.test/v1/resources/{recordId}", operation_id="getRecord")],
        options={
            "api_bola_test_authorized": True,
            "api_bola_synthetic_records_confirmed": True,
            "api_bola_test_resources": [fixture],
            "cookies": [{"name": "identity", "value": "primary"}],
            "victim_cookies": [{"name": "identity", "value": "secondary"}],
        },
    )

    APIContractSecurityModule(context).run()

    assert context.foreign_response.closed is True
    assert context.shared["api_security_summary"]["bola_not_tested"] == 1
