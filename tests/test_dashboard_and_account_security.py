"""Regression checks for unsafe log rendering and account-security actions."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_scan_progress_logs_are_rendered_as_text():
    source = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")

    assert "messageSpan.textContent = cleanText" in source
    assert "div.innerHTML" not in source


def test_disabling_2fa_requires_password_and_current_totp():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    profile = (ROOT / "scanner" / "templates" / "profile.html").read_text(encoding="utf-8")

    route_start = routes.index("def disable_2fa_route")
    route_end = routes.index("# =========================== Password Reset", route_start)
    route = routes[route_start:route_end]

    assert "current_user.check_password(password)" in route
    assert "pyotp.TOTP(current_user.otp_secret).verify(otp" in route
    assert 'name="current_password"' in profile
    assert 'name="otp"' in profile


def test_logout_is_post_only_and_uses_csrf_protected_form():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    base = (ROOT / "scanner" / "templates" / "base.html").read_text(encoding="utf-8")

    assert "@main_bp.route('/logout', methods=['POST'])" in routes
    assert 'method="POST"' in base
    assert "name=\"csrf_token\"" in base


def test_login_requires_confirmed_email_after_valid_credentials():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")

    assert "if not user.is_email_confirmed:" in routes


def test_scan_progress_page_exposes_live_network_budget_and_module_health():
    template = (ROOT / "scanner" / "templates" / "scan_progress.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")

    for element_id in (
        "network-budget-text",
        "network-budget-bar",
        "stat-blocked",
        "stat-module-summary",
        "resource-budget-alert",
    ):
        assert element_id in template

    assert "network_operations" in script
    assert "max_network_operations" in script
    assert "resource_budget_exhausted" in script
    assert "statModuleSummary" in script
    assert "textContent" in script

def test_preview_auto_confirmation_is_explicitly_opt_in():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    assert 'os.getenv("SCANNER_PREVIEW_AUTO_CONFIRM", "0")' in routes
    assert "is_email_confirmed=preview_auto_confirm" in routes
    assert "if preview_auto_confirm:" in routes

def test_login_accepts_username_or_email_without_email_only_validation():
    forms = (ROOT / "scanner" / "forms.py").read_text(encoding="utf-8")
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    template = (ROOT / "scanner" / "templates" / "login.html").read_text(encoding="utf-8")

    assert "identifier = StringField(" in forms
    assert "اسم المستخدم أو البريد الإلكتروني" in forms
    assert "func.lower(User.email)" in routes
    assert "func.lower(User.username)" in routes
    assert "form.identifier.data.strip()" in routes
    assert "form.identifier" in template
    assert "form.email.label" not in template


def test_password_reset_passes_email_string_and_fails_closed_without_smtp():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    utils = (ROOT / "scanner" / "utils.py").read_text(encoding="utf-8")
    template = (ROOT / "scanner" / "templates" / "request_reset.html").read_text(encoding="utf-8")

    assert "send_password_reset_email(user.email)" in routes
    assert "send_password_reset_email(user)" not in routes
    assert '("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD")' in utils
    assert "return False" in utils
    assert "not mail_available" in routes
    assert "لن يتم إنشاء رابط استعادة غير موثّق أو عرضه داخل الصفحة" in template


def test_advanced_tabs_work_without_bootstrap_and_preferences_survive_refresh():
    page = (ROOT / "scanner" / "templates" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "index.js").read_text(encoding="utf-8")

    assert 'id="advanced-tab"' in page
    assert 'id="advanced-panel"' in page
    assert 'data-persistence-key="ethical-scanner-options-v1:{{ current_user.id }}"' in page
    assert "function activateTab(button)" in script
    assert "event.stopPropagation()" in script
    assert "sessionStorage.setItem(persistenceKey" in script
    assert "sessionStorage.getItem(persistenceKey)" in script
    assert "'password_value'" in script
    assert "'authorization_confirmed'" in script
    assert "neverPersist" in script


def test_scan_submission_acknowledges_queue_without_waiting_for_worker():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "index.js").read_text(encoding="utf-8")

    assert 'request.headers.get("X-Requested-With", "").lower() == "xmlhttprequest"' in routes
    assert '"progress_url": progress_url' in routes
    assert "}), 202" in routes
    assert "'X-Requested-With': 'XMLHttpRequest'" in script
    assert "payload.progress_url" in script


def test_scan_progress_uses_worker_timestamps_and_truthful_queue_state():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    core = (ROOT / "scanner" / "scanner_core.py").read_text(encoding="utf-8")
    queue = (ROOT / "scanner" / "queueing.py").read_text(encoding="utf-8")
    template = (ROOT / "scanner" / "templates" / "scan_progress.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")

    assert '"queued_at_epoch": time.time()' in queue
    assert '"started_at_epoch": time.time()' in core
    assert '"finished_at_epoch": time.time()' in core
    assert "'elapsed_seconds': elapsed_seconds" in routes
    assert "data-initial-status=" in template
    assert "initial_status or 'queued'" in template
    assert "data.elapsed_seconds" in script
    assert "lastLogSnapshot" in script
