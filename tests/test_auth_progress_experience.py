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
    assert "لا ترسل فحصًا جديدًا" in script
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


def test_ci_syntax_checks_authentication_scripts():
    ci = read(".github/workflows/ci.yml")
    assert "node --check scanner/static/js/auth.js" in ci
    assert "node --check scanner/static/js/register.js" in ci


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
    assert "{{ initial_phase or 'تهيئة المحرك' }}" in page
