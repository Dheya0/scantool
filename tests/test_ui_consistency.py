"""Regression contracts for the shared user interface and its key actions."""

from pathlib import Path

from jinja2 import Environment


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "scanner" / "templates"
STATIC = ROOT / "scanner" / "static"


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def test_all_templates_parse_after_shared_shell_changes():
    environment = Environment()
    for template in sorted(TEMPLATES.rglob("*.html")):
        environment.parse(template.read_text(encoding="utf-8"))


def test_shared_shell_owns_theme_and_loads_one_global_controller():
    base = read("scanner/templates/base.html")
    controller = read("scanner/static/js/app.js")

    assert "css/unified-ui.css" in base
    assert "css/design-system.css" in base
    assert "js/app.js" in base
    assert base.count('id="theme-toggler"') == 1
    assert "toggle.addEventListener" not in base
    assert "localStorage.setItem('scanner_theme', theme)" in controller
    assert "aegis:themechange" in controller
    assert "themeBound" in controller


def test_primary_interactive_controls_have_page_controllers():
    index = read("scanner/templates/index.html")
    index_js = read("scanner/static/js/index.js")
    progress = read("scanner/templates/scan_progress.html")
    progress_js = read("scanner/static/js/scan_progress.js")
    site_map = read("scanner/templates/site_map.html")
    map_js = read("scanner/static/js/site_map.js")

    assert 'id="scan-form"' in index and "scanForm.addEventListener('submit'" in index_js
    assert 'id="ai-recon-btn"' in index and "aiBtn.addEventListener('click'" in index_js
    assert 'id="btn-abort-scan"' in progress and "btn-abort-scan" in progress_js
    for control in ("map-reset", "map-zoom-in", "map-zoom-out"):
        assert f'id="{control}"' in site_map
        assert f'getElementById("{control}")' in map_js
    assert 'id="critical-route-authorization-form"' in site_map
    assert 'critical-route-authorization-form' in map_js
    assert "reportValidity()" in map_js


def test_reports_expose_the_actual_execution_and_finding_lineage_contracts():
    html_report = read("scanner/templates/results.html")
    pdf_report = read("scanner/templates/report_template.html")

    for token in ("execution-audit-card", "module_registry", "registered_modules", "coverage_gaps", "finding-lineage",
                  "source_modules", "correlation", "verification_mode", "active_verification_performed"):
        assert token in html_report
    for token in ("execution-pipeline", "module_registry", "registered_modules", "module_states", "source_modules",
                  "correlation", "verification_mode", "active_verification_performed"):
        assert token in pdf_report


def test_reports_expose_multi_role_authorization_and_descriptor_decoded_grpc_metadata():
    html_report = read("scanner/templates/results.html")
    pdf_report = read("scanner/templates/report_template.html")

    for token in (
        "authorization_matrix_identities_configured",
        "authorization_matrix_roles_configured",
        "authorization_matrix_cells_tested",
        "authorization_matrix_cells_inconclusive",
        "authorization_matrix_not_tested",
        "authorization_matrix_violations",
        "authorization_matrix_cells",
        "cell.get('url'",
        "expected_access",
        "verified_violation",
        "grpc_descriptor_matched_endpoints",
        "grpc_messages_schema_resolved",
        "grpc_message_observations",
        "protobuf_fields",
        "field_type",
    ):
        assert token in html_report
        assert token in pdf_report

    for report in (html_report, pdf_report):
        assert "grpc_field_values_persisted" not in report or "values are not retained" in report or "لا تُحفظ قيم" in report
        assert "grpc_active_methods_tested" in report


def test_report_download_actions_are_backed_by_registered_routes():
    report = read("scanner/templates/results.html")
    routes = read("scanner/main_routes.py")

    assert "main.export_report_route" in report
    assert "main.download_report_route" in report
    assert '@main_bp.route(\'/export_report/<scan_id>/<export_format>\')' in routes
    assert '@main_bp.route(\'/download_report/<scan_id>/<lang>\')' in routes


def test_live_progress_lists_every_scheduled_engine_and_reports_real_statuses():
    core = read("scanner/scanner_core.py")
    api = read("scanner/api_routes.py")
    progress = read("scanner/static/js/scan_progress.js")
    template = read("scanner/templates/scan_progress.html")

    assert '"scheduled_modules": json.dumps(scheduled_names' in core
    assert '"module_state_details": json.dumps(safe_details' in core
    assert "'scheduled_modules': _safe_module_name_list(" in api
    assert "'module_states': _decode_status_json_field" in api
    assert "'available_modules': _safe_module_name_list(" in api
    assert "def _decode_status_json_field" in api
    assert 'id="scan-engine-list"' in template
    assert 'id="scan-engine-meta"' in template
    assert "available_modules" in progress
    assert "registry_import_failures" in progress
    assert "auto_enabled_modules" in progress
    for state in ("queued", "unstarted", "running", "completed", "partial", "failed", "timed_out", "skipped"):
        assert state + ":" in progress
    assert "container.replaceChildren(fragment)" in progress
    assert "name.textContent = entry.name" in progress


def test_auth_pages_have_visible_shared_theme_controls_and_light_theme_tokens():
    base = read("scanner/templates/base.html")
    app = read("scanner/static/js/app.js")
    auth_css = read("scanner/static/css/auth.css")
    for page in ("login.html", "register.html"):
        source = read("scanner/templates/" + page)
        assert 'data-theme-toggle' in source
        assert 'data-theme-icon' in source
        assert 'class="auth-form-topline"' in source
    assert 'data-theme-toggle' in base
    assert "querySelectorAll(themeButtonSelector)" in app
    assert "themeBound" in app
    assert '[data-bs-theme="light"] body.auth-page .auth-control' in auth_css
    assert '[data-bs-theme="light"] body.auth-page .auth-form-heading h2' in auth_css


def test_report_and_application_map_follow_shared_theme_tokens():
    report = read("scanner/templates/results.html")
    unified = read("scanner/static/css/unified-ui.css")
    site_map = read("scanner/static/js/site_map.js")
    map_template = read("scanner/templates/site_map.html")

    # The current report uses CSS severity bars and native disclosures, not a Chart.js canvas.
    assert "severity-breakdown" in report
    assert "severity-breakdown-track" in report
    assert 'id="severityChart"' not in report
    assert "#report-container .text-white" in unified
    assert "#report-container .text-white-50" in unified
    assert "#report-container .bg-dark" in unified
    assert "#report-container .evidence-box" in unified

    assert "aegis:themechange" in site_map
    assert "getComputedStyle(document.documentElement)" in site_map
    assert "var(--es-text" in map_template
    assert "var(--es-muted" in map_template
    assert "var(--es-faint" in map_template


def test_dashboard_theme_toggle_uses_the_shared_theme_controller():
    dashboard = read("scanner/templates/index.html")
    controller = read("scanner/static/js/app.js")
    unified = read("scanner/static/css/unified-ui.css")

    assert 'class="chat-theme-toggle"' in dashboard
    assert 'data-theme-toggle' in dashboard
    assert 'data-theme-icon' in dashboard
    assert "querySelectorAll(themeButtonSelector)" in controller
    assert ".chat-theme-toggle" in unified
    assert ".chat-settings-content .form-select" in unified
    assert "background: var(--es-inset) !important" in unified


def test_custom_page_scripts_use_the_base_template_script_block():
    import re

    base = read("scanner/templates/base.html")
    supported_blocks = set(re.findall(r"{%\s*block\s+([A-Za-z0-9_]+)\s*%}", base))
    templates = sorted((ROOT / "scanner" / "templates").rglob("*.html"))
    for template in templates:
        if template.name == "base.html":
            continue
        source = template.read_text(encoding="utf-8")
        declared = set(re.findall(r"{%\s*block\s+([A-Za-z0-9_]+)\s*%}", source))
        assert declared.issubset(supported_blocks), (
            f"{template.name} declares unsupported Jinja blocks: {sorted(declared - supported_blocks)}"
        )

    expected_scripts = {
        "contact.html": "js/contact.js",
        "profile.html": "js/profile.js",
        "setup_2fa.html": "js/setup_2fa.js",
        "verify_2fa.html": "js/verify_2fa.js",
    }
    for template_name, script_path in expected_scripts.items():
        source = read("scanner/templates/" + template_name)
        assert "{% block page_scripts %}" in source
        assert "{% block scripts %}" not in source
        assert script_path in source


def test_static_contact_counter_uses_the_real_server_maximum_without_jinja():
    script = read("scanner/static/js/contact.js")
    template = read("scanner/templates/contact.html")

    assert "{{" not in script
    assert "messageTextarea.getAttribute('maxlength')" in script
    assert "maxlength=1000" in template
    assert "const maxLength = Number.isInteger(configuredMaxLength)" in script


def test_2fa_verification_script_checks_form_before_querying_its_controls():
    script = read("scanner/static/js/verify_2fa.js")
    guard = script.index("if (!this.form)")
    query_controls = script.index("this.digitInputs = this.form.querySelectorAll")
    assert guard < query_controls
    assert "The verification form was not found." in script


def test_ai_recon_frontend_consumes_nested_results_and_reports_unavailable_states():
    script = read("scanner/static/js/index.js")
    module = read("scanner/modules/AIReconModule.py")
    requirements = read("requirements.txt")

    assert "data.analysis" in script
    assert "module_status" in script
    assert "gemini_api_key_missing" in script
    assert "summary_ar" in script
    assert "from google import genai" in module
    assert "genai.Client(api_key=self.api_key)" in module
    assert "gemini-3.8-flash" in module
    assert "google-genai" in requirements
    assert "import google.generativeai" not in module


def test_pdf_runtime_uses_the_installed_chromium_without_legacy_wkhtmltopdf():
    dockerfile = read("Dockerfile")
    routes = read("scanner/main_routes.py")
    requirements = read("requirements.txt")
    report = read("scanner/templates/report_template.html")

    assert "CHROME_BIN=/usr/bin/chromium" in dockerfile
    assert "chromium --version" in dockerfile
    assert "_render_report_pdf_with_chromium" in routes
    assert "wkhtmltopdf" not in dockerfile + routes + requirements
    assert "pdfkit" not in requirements
    assert "severity-chart-list" in report
    assert "<canvas id=\"severityChart\">" not in report
    assert "<script" not in report
    assert "fonts.googleapis.com" not in report


def test_unconfigured_oauth_providers_are_not_rendered_as_working_buttons():
    routes = read("scanner/main_routes.py")
    login = read("scanner/templates/login.html")

    assert "oauth_providers = {" in routes
    assert "oauth_providers=oauth_providers" in routes
    assert "{% if oauth_providers.google %}" in login
    assert "{% if oauth_providers.github %}" in login


def test_contact_form_explains_and_disables_email_delivery_without_smtp():
    routes = read("scanner/main_routes.py")
    contact = read("scanner/templates/contact.html")

    assert "mail_available = all(" in routes
    assert "mail_available=mail_available" in routes
    assert "disabled=not mail_available" in contact
    assert "{{ t('contact.mail_warning') }}" in contact
    from scanner.i18n import TRANSLATIONS
    assert "MAIL_SERVER" in TRANSLATIONS["contact.mail_warning"]["ar"]


def test_every_executable_template_script_uses_flask_talisman_nonce():
    import re

    templates = sorted((ROOT / "scanner" / "templates").rglob("*.html"))
    for template in templates:
        source = template.read_text(encoding="utf-8")
        assert "g.csp_nonce" not in source, template.name
        inline_event = re.search(
            r"""\s+on[a-z][a-z0-9_-]*\s*=""",
            source,
            flags=re.IGNORECASE,
        )
        assert inline_event is None, f"{template.name} contains an inline event handler blocked by CSP"
        for attributes in re.findall(r"<script\b([^>]*)>", source, flags=re.IGNORECASE):
            script_type = re.search(r"""\btype\s*=\s*["']([^"']+)["']""", attributes, flags=re.IGNORECASE)
            if script_type and script_type.group(1).casefold() in {"application/json", "application/ld+json", "importmap"}:
                continue
            assert re.search(
                r"""\bnonce\s*=\s*["']{{\s*csp_nonce\(\)\s*}}["']""",
                attributes,
                flags=re.IGNORECASE,
            ), f"{template.name} contains an executable script without the per-request CSP nonce"

    talisman_setup = read("scanner/__init__.py")
    assert "content_security_policy_nonce_in=['script-src']" in talisman_setup


def test_flask_flash_messages_are_consumed_once_by_the_shared_shell():
    templates = sorted((ROOT / "scanner" / "templates").rglob("*.html"))
    consumers = [
        template.name
        for template in templates
        if "get_flashed_messages" in template.read_text(encoding="utf-8")
    ]
    assert consumers == ["base.html"]


def test_robots_and_retryable_503_contracts_are_registered():
    routes = read("scanner/main_routes.py")
    api_routes = read("scanner/api_routes.py")

    assert "@main_bp.route('/robots.txt')" in routes
    assert "Disallow: /results/" in routes
    assert "Retry-After" in routes
    assert "Retry-After" in api_routes


def test_dashboard_preview_uses_an_existing_static_asset():
    template = read("scanner/templates/index.html")
    assert "images/hero-shield.svg" in template
    assert (STATIC / "images" / "hero-shield.svg").is_file()
