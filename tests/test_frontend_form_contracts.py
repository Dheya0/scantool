"""Deeper UI-to-backend contracts for forms, security actions, and live polling."""
import ast
import json
from pathlib import Path
import re

import pytest
from werkzeug.datastructures import MultiDict

from scanner.utils import validate_scan_options


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "scanner" / "templates"
STATIC_JS = ROOT / "scanner" / "static" / "js"


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def _main_route_methods():
    """Read Flask route methods from the source AST without importing route modules."""
    source = read("scanner/main_routes.py")
    module = ast.parse(source)
    methods_by_endpoint = {}
    for node in ast.walk(module):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            target = decorator.func
            if not (
                isinstance(target, ast.Attribute)
                and target.attr == "route"
                and isinstance(target.value, ast.Name)
                and target.value.id == "main_bp"
            ):
                continue
            methods = {"GET", "HEAD", "OPTIONS"}
            for keyword in decorator.keywords:
                if keyword.arg == "methods":
                    methods = {str(value).upper() for value in ast.literal_eval(keyword.value)}
                    break
            methods_by_endpoint[f"main.{node.name}"] = methods
    return methods_by_endpoint


def _form_classes():
    """Return declared WTForms fields for each FlaskForm subclass."""
    source = read("scanner/forms.py")
    classes = {}
    pattern = re.compile(
        r"^class\s+(\w+)\(FlaskForm\):(?P<body>.*?)(?=^class\s+|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    for match in pattern.finditer(source):
        classes[match.group(1)] = set(re.findall(
            r"^\s{4}(\w+)\s*=\s*\w+Field\b",
            match.group("body"),
            flags=re.MULTILINE,
        ))
    return classes


def test_all_rendered_wtforms_fields_exist_on_the_backend_forms():
    classes = _form_classes()
    template_contracts = {
        "contact.html": {"form": "ContactForm"},
        "login.html": {"form": "LoginForm"},
        "register.html": {"form": "RegistrationForm"},
        "request_reset.html": {"form": "RequestResetForm"},
        "reset_password.html": {"form": "ResetPasswordForm"},
        "setup_2fa.html": {"form": "TwoFaForm"},
        "verify_2fa.html": {"form": "TwoFaForm"},
        "profile.html": {
            "change_password_form": "ChangePasswordForm",
            "delete_account_form": "DeleteAccountForm",
        },
    }
    for template_name, form_variables in template_contracts.items():
        source = read(f"scanner/templates/{template_name}")
        for variable, class_name in form_variables.items():
            referenced = {
                field
                for name, field in re.findall(
                    rf"\b({re.escape(variable)})\.(\w+)",
                    source,
                )
                if field not in {"hidden_tag", "csrf_token"}
            }
            missing = referenced - classes[class_name]
            assert not missing, (
                f"{template_name} references fields absent from {class_name}: "
                f"{sorted(missing)}"
            )


def test_every_post_form_targets_a_post_enabled_route_and_contains_csrf():
    methods = _main_route_methods()
    blank_action_routes = {
        "contact.html": "main.contact_route",
        "reset_password.html": "main.reset_password_route",
        "setup_2fa.html": "main.setup_2fa_route",
        "verify_2fa.html": "main.verify_2fa_route",
    }
    variable_action_routes = {
        "site_map.html": "main.critical_route_active_test_route",
    }
    for template in TEMPLATES.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        for match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", source, flags=re.IGNORECASE | re.DOTALL):
            attrs, body = match.group(1), match.group(2)
            method_match = re.search(r"\bmethod\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.IGNORECASE)
            if not method_match or method_match.group(1).upper() != "POST":
                continue

            action_match = re.search(r"""\baction\s*=\s*(['"])(.*?)\1""", attrs, re.IGNORECASE)
            action = action_match.group(2) if action_match else ""
            endpoint_match = re.search(r"url_for\(\s*['\"]([^'\"]+)['\"]", action)
            if endpoint_match:
                endpoint = endpoint_match.group(1)
            elif template.name in blank_action_routes:
                endpoint = blank_action_routes[template.name]
            elif template.name in variable_action_routes:
                endpoint = variable_action_routes[template.name]
            else:
                raise AssertionError(
                    f"{template.name} has a POST form with no verifiable route action: {attrs}"
                )

            assert "POST" in methods.get(endpoint, set()), (
                f"{template.name} POST form targets a route that does not accept POST: {endpoint}"
            )
            has_csrf = (
                re.search(r"\bname\s*=\s*['\"]csrf_token['\"]", body, re.IGNORECASE)
                or re.search(r"hidden_tag\s*\(", body)
                or re.search(r"csrf_token\s*\(", body)
            )
            assert has_csrf, f"{template.name} POST form is missing its CSRF field: {endpoint}"


def test_dashboard_scan_fields_are_all_consumed_by_the_backend_validator():
    template = read("scanner/templates/index.html")
    form_start = template.index('<form id="scan-form"')
    form_end = template.index("</form>", form_start)
    form_html = template[form_start:form_end]
    submitted_names = set(re.findall(r"\bname\s*=\s*['\"]([^'\"]+)['\"]", form_html))

    validator = read("scanner/utils.py")
    validator_start = validator.index("def validate_scan_options(")
    validator_end = validator.index("# ========================================================================", validator_start)
    validator_body = validator[validator_start:validator_end]
    consumed_names = set(re.findall(
        r"(?:form_data|get_site_values)\.(?:get|getlist)\(\s*['\"]([^'\"]+)['\"]",
        validator_body,
    ))
    dynamic_tuple = re.search(r"for key in \((.*?)\):", validator_body, flags=re.DOTALL)
    if dynamic_tuple:
        consumed_names.update(re.findall(r"['\"]([^'\"]+)['\"]", dynamic_tuple.group(1)))

    # CSRF is consumed by Flask-WTF before the route; every other submitted scan
    # option must have a corresponding server-side normalization/validation path.
    unmapped = submitted_names - consumed_names - {"csrf_token"}
    assert not unmapped, f"Dashboard submits fields ignored by validate_scan_options: {sorted(unmapped)}"
    assert "scan_verification_token" not in template + read("scanner/main_routes.py"), (
        "Remove unused scan-verification nonce instead of presenting it as an enforced control."
    )


def test_site_intelligence_hidden_checkbox_pair_is_interpreted_as_a_multi_value_control(monkeypatch):
    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    common = [
        ("target_url", "https://example.com"),
        ("authorization_confirmed", "on"),
    ]
    enabled = validate_scan_options(MultiDict(common + [
        ("site_intelligence_enabled", "false"),
        ("site_intelligence_enabled", "true"),
    ]))
    disabled = validate_scan_options(MultiDict(common + [
        ("site_intelligence_enabled", "false"),
    ]))
    assert enabled["site_intelligence_enabled"] is True
    assert disabled["site_intelligence_enabled"] is False


def test_bopla_fixture_validator_preserves_shared_synthetic_resource_marker(monkeypatch):
    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    fixture = {
        "url": "https://example.com/api/records/synthetic-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "resource_marker": "SYNTHETIC-RESOURCE-MARKER-456",
        "operation_id": "getSyntheticRecord",
        "restricted_property_names": ["salary", "profile.ssn"],
        "synthetic": True,
    }
    options = validate_scan_options(MultiDict([
        ("target_url", "https://example.com"),
        ("authorization_confirmed", "on"),
        ("api_bola_test_authorized", "on"),
        ("api_bola_synthetic_records_confirmed", "on"),
        ("api_bola_test_resources", json.dumps([fixture])),
    ]))

    normalized = options["api_bola_test_resources"][0]
    assert normalized["resource_marker"] == "SYNTHETIC-RESOURCE-MARKER-456"
    assert normalized["restricted_property_names"] == ["salary", "profile.ssn"]


def test_bopla_fixture_without_shared_marker_remains_bola_only(monkeypatch):
    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    fixture = {
        "url": "https://example.com/api/records/synthetic-001",
        "owner_account": "primary",
        "owner_marker": "SYNTHETIC-OWNER-MARKER-123",
        "operation_id": "getSyntheticRecord",
        "restricted_property_names": ["salary"],
        "synthetic": True,
    }
    options = validate_scan_options(MultiDict([
        ("target_url", "https://example.com"),
        ("authorization_confirmed", "on"),
        ("api_bola_test_authorized", "on"),
        ("api_bola_synthetic_records_confirmed", "on"),
        ("api_bola_test_resources", json.dumps([fixture])),
    ]))

    normalized = options["api_bola_test_resources"][0]
    assert normalized["resource_marker"] == ""
    assert normalized["owner_marker"] == "SYNTHETIC-OWNER-MARKER-123"


def test_sensitive_matrix_and_grpc_fields_are_excluded_from_dashboard_session_storage():
    source = read("scanner/static/js/index.js")
    never_persist_match = re.search(
        r"const neverPersist = new Set\(\[(.*?)\]\);",
        source,
        flags=re.DOTALL,
    )
    assert never_persist_match
    excluded = set(re.findall(r"['\"]([^'\"]+)['\"]", never_persist_match.group(1)))
    assert {
        "api_authorization_test_identities",
        "api_authorization_matrix_fixtures",
        "api_authorization_matrix_authorized",
        "api_authorization_matrix_synthetic_records_confirmed",
        "grpc_descriptor_set_base64",
        "grpc_descriptor_set_trusted",
        "grpc_message_decode_authorized",
        "grpc_synthetic_messages_confirmed",
    } <= excluded


def _valid_authorization_matrix_form():
    import json

    identities = [
        {
            "identity_id": "admin-session",
            "role": "admin",
            "cookies": [{"name": "sid", "value": "SYNTHETIC-ADMIN-SESSION"}],
        },
        {
            "identity_id": "user-session",
            "role": "user",
            "cookies": [{"name": "sid", "value": "SYNTHETIC-USER-SESSION"}],
        },
    ]
    fixtures = [{
        "url": "https://example.com/api/catalog/test-001",
        "operation_id": "getTestResource",
        "resource_marker": "SYNTHETIC-RESOURCE-001",
        "expected_access_by_role": {"admin": "allow", "user": "deny"},
        "synthetic": True,
    }]
    return [
        ("target_url", "https://example.com"),
        ("authorization_confirmed", "on"),
        ("api_authorization_matrix_authorized", "on"),
        ("api_authorization_matrix_synthetic_records_confirmed", "on"),
        ("api_authorization_test_identities", json.dumps(identities)),
        ("api_authorization_matrix_fixtures", json.dumps(fixtures)),
    ]


def test_multi_role_authorization_matrix_validator_preserves_distinct_encrypted_worker_sessions(monkeypatch):
    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    options = validate_scan_options(MultiDict(_valid_authorization_matrix_form()))

    identities = options["api_authorization_test_identities"]
    assert [(item["identity_id"], item["role"]) for item in identities] == [
        ("admin-session", "admin"),
        ("user-session", "user"),
    ]
    assert identities[0]["cookies"][0]["value"] == "SYNTHETIC-ADMIN-SESSION"
    fixture = options["api_authorization_matrix_fixtures"][0]
    assert fixture["expected_access_by_role"] == {"admin": "allow", "user": "deny"}
    assert fixture["method"] == "GET"
    assert fixture["synthetic"] is True


def test_multi_role_matrix_rejects_duplicate_cookie_sessions_and_missing_role_expectations(monkeypatch):
    import json

    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    duplicate = _valid_authorization_matrix_form()
    identities = json.loads(duplicate[-2][1])
    identities[1]["cookies"] = identities[0]["cookies"]
    duplicate[-2] = ("api_authorization_test_identities", json.dumps(identities))
    with pytest.raises(ValueError, match="distinct authentication session"):
        validate_scan_options(MultiDict(duplicate))

    missing_role = _valid_authorization_matrix_form()
    fixtures = json.loads(missing_role[-1][1])
    fixtures[0]["expected_access_by_role"] = {"admin": "allow"}
    missing_role[-1] = ("api_authorization_matrix_fixtures", json.dumps(fixtures))
    with pytest.raises(ValueError, match="allow/deny expectation"):
        validate_scan_options(MultiDict(missing_role))


def test_authorization_matrix_accepts_bearer_headers_and_explicit_anonymous_identity(monkeypatch):
    import json

    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    form = _valid_authorization_matrix_form()
    identities = [
        {
            "identity_id": "administrator",
            "role": "admin",
            "headers": {"Authorization": "Bearer SYNTHETIC-ADMIN-TOKEN"},
        },
        {
            "identity_id": "anonymous",
            "role": "anonymous",
            "anonymous": True,
        },
    ]
    fixtures = [{
        "url": "https://example.com/api/catalog/test-001",
        "operation_id": "getTestResource",
        "resource_marker": "SYNTHETIC-RESOURCE-001",
        "expected_access_by_role": {"admin": "allow", "anonymous": "deny"},
        "synthetic": True,
    }]
    form[-2] = ("api_authorization_test_identities", json.dumps(identities))
    form[-1] = ("api_authorization_matrix_fixtures", json.dumps(fixtures))

    options = validate_scan_options(MultiDict(form))

    assert options["api_authorization_test_identities"][0]["cookies"] == []
    assert options["api_authorization_test_identities"][0]["headers"] == {
        "Authorization": "Bearer SYNTHETIC-ADMIN-TOKEN"
    }
    assert options["api_authorization_test_identities"][1]["anonymous"] is True
    assert options["api_authorization_test_identities"][1]["headers"] == {}


def test_authorization_matrix_rejects_transport_headers_and_duplicate_header_sessions(monkeypatch):
    import json

    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    for header_name, header_value in (
        ("Host", "attacker.example"),
        ("Content-Length", "0"),
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-Method-Override", "PATCH"),
        ("X-Original-URL", "/admin/delete"),
        ("X-Rewrite-URL", "/admin/delete"),
        ("X-Forwarded-Host", "outside.example"),
    ):
        forbidden = _valid_authorization_matrix_form()
        identities = json.loads(forbidden[-2][1])
        identities[0]["headers"] = {header_name: header_value}
        forbidden[-2] = ("api_authorization_test_identities", json.dumps(identities))
        with pytest.raises(ValueError, match="prohibited or duplicate HTTP header"):
            validate_scan_options(MultiDict(forbidden))

    control_value = _valid_authorization_matrix_form()
    identities = json.loads(control_value[-2][1])
    identities[0]["headers"] = {"Authorization": "Bearer safe\r\nX-Injected: yes"}
    control_value[-2] = ("api_authorization_test_identities", json.dumps(identities))
    with pytest.raises(ValueError, match="no control characters"):
        validate_scan_options(MultiDict(control_value))

    duplicate = _valid_authorization_matrix_form()
    identities = [
        {"identity_id": "admin", "role": "admin",
         "headers": {"Authorization": "Bearer SAME-SESSION"}},
        {"identity_id": "user", "role": "user",
         "headers": {"authorization": "Bearer SAME-SESSION"}},
    ]
    duplicate[-2] = ("api_authorization_test_identities", json.dumps(identities))
    with pytest.raises(ValueError, match="distinct authentication session"):
        validate_scan_options(MultiDict(duplicate))


def test_grpc_descriptor_input_requires_trust_and_both_active_decode_acknowledgements(monkeypatch):
    import base64

    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    encoded = base64.b64encode(b"bounded-descriptor-input").decode("ascii")
    common = [
        ("target_url", "https://example.com"),
        ("authorization_confirmed", "on"),
        ("grpc_descriptor_set_base64", encoded),
    ]
    with pytest.raises(ValueError, match="trusted operator-provided schema"):
        validate_scan_options(MultiDict(common))

    enabled = validate_scan_options(MultiDict(common + [
        ("grpc_descriptor_set_trusted", "on"),
        ("grpc_message_decode_authorized", "on"),
        ("grpc_synthetic_messages_confirmed", "on"),
    ]))
    assert enabled["grpc_descriptor_set_trusted"] is True
    assert enabled["grpc_message_decode_authorized"] is True
    assert enabled["grpc_synthetic_messages_confirmed"] is True
    assert enabled["grpc_descriptor_set_base64"] == encoded

    with pytest.raises(ValueError, match="both explicit authorization"):
        validate_scan_options(MultiDict(common + [
            ("grpc_descriptor_set_trusted", "on"),
            ("grpc_message_decode_authorized", "on"),
        ]))


def test_every_first_party_page_controller_is_referenced_by_a_template():
    references = set()
    for template in TEMPLATES.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        references.update(re.findall(
            r"filename\s*=\s*['\"](js/[^'\"]+)['\"]",
            source,
        ))

    unreferenced = sorted(
        f"js/{script.name}"
        for script in STATIC_JS.glob("*.js")
        if script.name != "bootstrap.bundle.min.js"
        and f"js/{script.name}" not in references
    )
    assert not unreferenced, f"Unreferenced first-party JavaScript files remain: {unreferenced}"


def test_live_progress_payload_matches_the_browser_polling_contract():
    route_source = read("scanner/main_routes.py")
    route_start = route_source.index("def scan_status_route(")
    route_end = route_source.index("@main_bp.route", route_start + 1)
    route = route_source[route_start:route_end]
    script = read("scanner/static/js/scan_progress.js")

    top_level = (
        "status", "progress", "phase", "elapsed_seconds", "queue_wait_seconds",
        "results_url", "log", "available_modules", "scheduled_modules",
        "selected_modules", "auto_enabled_modules", "passive_observers",
        "registry_import_failures", "rejected_modules", "module_states",
        "module_state_details", "live_stats",
    )
    for key in top_level:
        assert f"'{key}':" in route, f"scan_status_route omits {key}"
        assert f"data.{key}" in script, f"Progress controller does not consume {key}"

    live_fields = (
        "requests_made", "vulnerabilities_found", "errors_encountered",
        "requests_blocked", "network_operations", "max_network_operations",
        "modules_completed", "modules_cached", "modules_active", "modules_failed",
        "modules_total", "network_rate_per_second", "rate_limit_waits",
        "resource_budget_exhausted",
    )
    for key in live_fields:
        assert f"'{key}':" in route, f"scan_status_route.live_stats omits {key}"
        assert f"live.{key}" in script, f"Progress controller does not consume live_stats.{key}"


def test_progress_abort_and_critical_route_forms_use_their_matching_backend_fields():
    progress = read("scanner/templates/scan_progress.html")
    progress_js = read("scanner/static/js/scan_progress.js")
    main_routes = read("scanner/main_routes.py")
    site_map = read("scanner/templates/site_map.html")
    site_map_js = read("scanner/static/js/site_map.js")

    assert "main.abort_scan_route" in progress
    assert "this.abortUrl" in progress_js
    assert "'X-CSRFToken': csrfToken" in progress_js
    assert "@main_bp.route('/abort_scan/<scan_id>', methods=['POST'])" in main_routes

    active_form = re.search(
        r'<form\b([^>]*)id="critical-route-authorization-form"([^>]*)>(.*?)</form>',
        site_map,
        flags=re.DOTALL,
    )
    assert active_form, "Critical-route authorization form is missing"
    form_source = active_form.group(1) + active_form.group(2) + active_form.group(3)
    submitted = set(re.findall(r"\bname\s*=\s*['\"]([^'\"]+)['\"]", form_source))
    route_start = main_routes.index("def critical_route_active_test_route(")
    route_end = main_routes.index("@main_bp.route", route_start + 1)
    route = main_routes[route_start:route_end]
    consumed = set(re.findall(r'request\.form\.get\(["\']([^"\']+)["\']', route))
    assert submitted - {"csrf_token"} == consumed
    assert "critical-route-authorization-form" in site_map_js

def test_2fa_controllers_do_not_call_shadowable_form_submit_method():
    for path in (
        "scanner/static/js/setup_2fa.js",
        "scanner/static/js/verfiy_2fa.js",
    ):
        source = read(path)
        assert "HTMLFormElement.prototype.requestSubmit.call(this.form)" in source
        assert "this.form.submit()" not in source

