"""Regression checks for the authentication and live progress experience."""

from pathlib import Path

from jinja2 import Environment


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def test_login_view_has_accessible_fields_csrf_and_account_recovery():
    page = read("scanner/templates/login.html")
    assert "data-auth-form" in page
    assert "form.hidden_tag()" in page
    assert 'id="identifier"' in page
    assert 'autocomplete="username"' in page
    assert 'id="login-password"' in page
    assert 'autocomplete="current-password"' in page
    assert "data-password-toggle" in page
    assert "main.request_reset_route" in page
    assert "main.oauth_login" in page


def test_registration_password_meter_matches_server_complexity_rules():
    page = read("scanner/templates/register.html")
    script = read("scanner/static/js/register.js")
    forms = read("scanner/forms.py")
    for requirement in ("req-length", "req-upper", "req-lower", "req-number", "req-special"):
        assert requirement in page
        assert requirement in script
    assert "re.search(r'[a-z]', p)" in forms
    assert "aria-valuenow" in script
    assert "password-match-status" in page
    assert 'id="confirm-password-input"' in page


def test_authentication_pages_load_shared_accessible_interactions():
    login = read("scanner/templates/login.html")
    register = read("scanner/templates/register.html")
    auth_js = read("scanner/static/js/auth.js")
    assert "css/auth.css" in login and "css/auth.css" in register
    assert "js/auth.js" in login and "js/auth.js" in register
    assert "aria-pressed" in auth_js
    assert "aria-busy" in auth_js
    assert "setCustomValidity" in auth_js
    assert "sessionStorage" not in auth_js
    assert "localStorage" not in auth_js


def test_progress_page_exposes_connection_abort_module_and_budget_state():
    page = read("scanner/templates/scan_progress.html")
    for marker in (
        "data-status-url=",
        "data-abort-url=",
        'id="scan-status"',
        'id="status-connection"',
        'id="scan-last-update"',
        'id="stat-modules-progress"',
        'id="modules-progress-bar"',
        'id="network-budget-bar"',
        'id="resource-budget-alert"',
        'id="log-terminal"',
    ):
        assert marker in page


def test_progress_monitor_uses_backoff_safe_logs_and_explicit_abort_url():
    script = read("scanner/static/js/scan_progress.js")
    assert "_scheduleNextPoll" in script
    assert "Math.min(15000" in script
    assert "AbortController" in script
    assert "this.container.dataset.abortUrl" in script
    assert "messageSpan.textContent = cleanText" in script
    assert "message.innerHTML" not in script
    assert "tr('sp.connection_lost'" in script
    assert "lastLogSnapshot" in script
    assert "STATUS CONNECTION INTERRUPTED" in script


def test_abort_routes_resolve_current_redis_client_after_reinitialization():
    main_routes = read("scanner/main_routes.py")
    api_routes = read("scanner/api_routes.py")
    assert "def _active_redis_client():" in main_routes
    assert "def _active_redis_client():" in api_routes

    web_start = main_routes.index("def abort_scan_route(scan_id):")
    web_end = main_routes.index("@main_bp.route", web_start + 1)
    web_abort = main_routes[web_start:web_end]

    api_start = api_routes.index("def abort_scan(user, scan_id):")
    api_end = api_routes.index("@api_bp.route", api_start + 1)
    api_abort = api_routes[api_start:api_end]

    assert "active_redis = _active_redis_client()" in web_abort
    assert "active_redis.hset" in web_abort
    assert "active_redis = _active_redis_client()" in api_abort
    assert "active_redis.hset" in api_abort


def test_ci_syntax_checks_every_first_party_browser_script():
    ci = read(".github/workflows/ci.yml")
    assert "for script in scanner/static/js/*.js" in ci
    assert 'node --check "$script"' in ci
    assert 'scanner/static/js/bootstrap.bundle.min.js' in ci


def test_auth_templates_compile_as_valid_jinja():
    environment = Environment()
    for template in ("login.html", "register.html"):
        source = read(f"scanner/templates/{template}")
        environment.parse(source)


def test_progress_monitor_bootstraps_before_or_after_dom_ready():
    script = read("scanner/static/js/scan_progress.js")
    assert "function bootstrapScanProgress()" in script
    assert "document.readyState === 'loading'" in script
    assert "document.addEventListener('DOMContentLoaded', bootstrapScanProgress, { once: true })" in script
    assert "window.__ethicalScanProgressManager = new ScanProgressManager" in script
    assert "document.addEventListener('DOMContentLoaded', () => new ScanProgressManager" not in script


def test_progress_routes_surface_rq_worker_pickup_state():
    routes = read("scanner/main_routes.py")
    assert "get_scan_job_status(scan_id)" in routes
    assert "'worker_state': rq_job_status" in routes
    assert "initial_phase=initial_phase" in routes
    page = read("scanner/templates/scan_progress.html")
    assert "{{ initial_phase or t('scan.init_engine') }}" in page


def test_global_design_system_is_loaded_after_page_styles():
    base = read("scanner/templates/base.html")
    design = read("scanner/static/css/design-system.css")
    assert base.index("{% block head_extra %}") < base.index("css/design-system.css")
    for token in ("--es-bg", "--es-surface", "--es-text", "--es-primary", "--es-line"):
        assert token in design
    assert "app-topbar" in base
    assert "app-main-wide" in base


def test_progress_page_is_compact_and_uses_the_shared_layout():
    page = read("scanner/templates/scan_progress.html")
    assert 'class="app-body scan-progress-page"' in page
    assert "MODULE HEALTH" not in page
    assert "RESOURCE BUDGET" not in page
    assert "ضوابط التشغيل" not in page
    assert 'class="scan-panel-title"' in page


def test_scan_start_control_is_after_reviewable_scan_options():
    page = read("scanner/templates/index.html")
    form_start = page.index('<form id="scan-form"')
    form_end = page.index("</form>", form_start)
    form = page[form_start:form_end]
    assert form.rfind("</details>") < form.index("chat-submit-row-bottom")
    assert form.index("chat-submit-row-bottom") < form_end
    assert form.count("chat-submit-button") == 1


def test_auth_pages_use_the_shared_body_shell():
    login = read("scanner/templates/login.html")
    register = read("scanner/templates/register.html")
    assert 'class="app-body auth-page"' in login
    assert 'class="app-body auth-page"' in register


def test_scan_progress_monitor_has_page_redirect_and_results_url_fallback():
    page = read("scanner/templates/scan_progress.html")
    script = read("scanner/static/js/scan_progress.js")
    assert "data-results-url=" in page
    assert "data-login-url=" in page
    assert "_probeForReportRedirect" in script
    assert "redirect: 'follow'" in script
    assert "data.results_url || this.resultsUrl" in script
    assert "finalUrl.pathname.startsWith('/results/')" in script
