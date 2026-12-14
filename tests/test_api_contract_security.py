"""Tests for bounded API-contract checks and explicit synthetic BOLA fixtures."""

from types import SimpleNamespace

from scanner.modules.APIContractSecurityModule import APIContractSecurityModule


class _Cookies:
    def __init__(self):
        self.values = {}

    def set(self, name, value, **_kwargs):
        self.values[str(name)] = str(value)


class _Session:
    def __init__(self):
        self.cookies = _Cookies()
        self.closed = False

    def close(self):
        self.closed = True


class _Response:
    def __init__(self, status=200, body='{"id":1}', content_type="application/json"):
        self.status_code = status
        self.text = body
        self.headers = {"Content-Type": content_type}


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
        self.calls.append((identity, method, url, kwargs))
        if self.response_factory and not identity:
            return self.response_factory("anonymous", method, url, kwargs)
        if "owner_marker" in url or url.endswith("/records/fixture-001"):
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
        "url": "https://api.example.test/v1/records/fixture-001",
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
        [_form(url="https://api.example.test/v1/records/{recordId}", operation_id="getRecord")],
        options=options,
        bola_foreign_access=True,
    )
    # The operation template is unresolved, so the fixture is rejected unless
    # the discovered GET operation itself maps to the exact concrete route.
    concrete = _form(
        url="https://api.example.test/v1/records/fixture-001",
        operation_id="getRecord",
    )
    context.forms = [concrete]
    APIContractSecurityModule(context).run()

    assert context.shared["api_security_summary"]["bola_verified"] == 1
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
        "url": "https://api.example.test/v1/records/fixture-001",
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
    assert not any(call[0] in {"primary", "secondary"} for call in context.calls)


def test_contract_engine_never_uses_methods_other_than_get():
    context = _Context([_form(method="DELETE")])
    APIContractSecurityModule(context).run()

    assert context.calls == []
    assert context.shared["api_security_summary"]["operations_tested"] == 0
