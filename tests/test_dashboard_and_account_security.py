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
    assert "{{ t('auth.mail_unavailable') }}" in template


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

def test_terminal_database_status_overrides_stale_redis_queue_state():
    from scanner.main_routes import _resolve_scan_status

    assert _resolve_scan_status("completed", "queued") == "completed"
    assert _resolve_scan_status("error", "running") == "error"
    assert _resolve_scan_status("aborted", "queued") == "aborted"
    assert _resolve_scan_status("running", "queued") == "running"
    assert _resolve_scan_status("queued", "running") == "running"
    assert _resolve_scan_status("queued", "queued") == "queued"


def test_scan_status_endpoint_reconciles_redis_with_persisted_report():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")

    assert "_resolve_scan_status(database_status, redis_status)" in routes
    assert "status_redis.hset(f\"scan:{scan_id}\"" in routes
    assert "scan_stats = report.get(\"scan_stats\")" in routes
    assert "results_url = url_for('main.results_route', scan_id=scan_id) if is_finished else None" in routes
    assert "terminal_note = (" in routes


def test_progress_page_has_asset_watchdog_and_visible_connection_failure_state():
    template = (ROOT / "scanner" / "templates" / "scan_progress.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")

    assert "__ethicalScanProgressWatchdog" in template
    assert "v=20261218-i18n2" in template
    assert "{{ t('scan.wait_time_init') }}" in template
    assert "window.__ethicalScanProgressLoaded = true" in script
    assert "STATUS CONNECTION INTERRUPTED" in script
    assert "tr('sp.connection_lost'" in script

def test_scan_progress_page_reconciles_finished_worker_before_rendering():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    start = routes.index("def scan_progress_route(scan_id):")
    end = routes.index("# ========================= PDF Report Download", start)
    route = routes[start:end]

    assert "reconcile_scan_state(scan)" in route
    assert "db.session.refresh(scan)" in route
    assert route.index("reconcile_scan_state(scan)") < route.index("if scan.status in ['completed', 'partial', 'error', 'aborted']")


def test_dashboard_recent_scan_history_is_tenant_scoped_and_bounded():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    template = (ROOT / "scanner" / "templates" / "index.html").read_text(encoding="utf-8")

    start = routes.index("def index_route():")
    end = routes.index("@main_bp.route('/contact'", start)
    route = routes[start:end]
    assert ".filter_by(user_id=current_user.id)" in route
    assert ".order_by(Scan.created_at.desc())" in route
    assert ".limit(8)" in route
    assert 'context["recent_scans"] = history' in route
    assert "chat-history-panel" in template
    assert "main.results_route" in template
    assert "main.scan_progress_route" in template


def test_results_route_does_not_sleep_waiting_for_empty_reports():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    start = routes.index("def results_route(scan_id):")
    end = routes.index("@main_bp.route('/sites')", start)
    route = routes[start:end]

    assert "reconcile_scan_state(scan)" in route
    assert "_resolve_scan_status(scan.status, redis_status)" in route
    assert "time.sleep" not in route
    assert "max_wait" not in route
    assert 'context["scan_status"] = status' in route


def test_report_distinguishes_completed_empty_findings_from_partial_or_failed_scans():
    template = (ROOT / "scanner" / "templates" / "results.html").read_text(encoding="utf-8")

    assert "report-state-banner" in template
    assert "scan_status" in template
    assert "{{ t('res.aborted') }}" in template
    assert "{{ t('res.unavailable') }}" in template
    assert "{{ t('res.no_vulns_note') }}" in template


def test_progress_page_never_claims_oast_is_connected_without_verification():
    template = (ROOT / "scanner" / "templates" / "scan_progress.html").read_text(encoding="utf-8")

    assert "{{ t('scan.oast_note') }}" in template
    assert "OOB Service" not in template
    assert "Connected" not in template


def test_pdf_export_reconciles_status_and_includes_completeness_warning():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    template = (ROOT / "scanner" / "templates" / "report_template.html").read_text(encoding="utf-8")

    start = routes.index("def download_report_route(scan_id, lang='en'):")
    end = routes.index("# ========================= OAuth Login", start)
    route = routes[start:end]
    assert "reconcile_scan_state(scan)" in route
    assert "_resolve_scan_status(scan.status, redis_status)" in route
    assert 'context["scan_status"] = status' in route
    assert 'context["report_warning"] = report_warning' in route
    assert 'lang in {"ar", "en"}' in route
    assert "pdf-state-banner" in template
    assert "أُوقف التقييم قبل اكتماله" in template
    assert "تعذر إكمال التقييم الأمني" in template
    assert "لا تثبت خلو التطبيق بالكامل" in template


def test_report_finding_details_are_native_and_severity_chart_has_no_external_dependency():
    template = (ROOT / "scanner" / "templates" / "results.html").read_text(encoding="utf-8")
    assert '<details class="finding-detail' in template
    assert 'data-bs-toggle="collapse"' not in template
    assert "severity-breakdown-track" in template
    assert "cdn.jsdelivr.net/npm/chart.js" not in template


def test_results_route_exposes_saved_discovery_coverage_and_safe_surface_lists():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    start = routes.index("def results_route(scan_id):")
    end = routes.index("@main_bp.route('/sites')", start)
    route = routes[start:end]
    for field in ("urls_found", "forms_found", "asset_references", "browser_network_observations", "graphql_schema_inventory"):
        assert field in route
    assert 'context["report_coverage"] = report_coverage' in route
    assert 'context["report_surface"] = report_surface' in route
    assert "sensitive_segment" in route


def test_site_map_approval_rows_open_the_corresponding_graph_node():
    template = (ROOT / "scanner" / "templates" / "site_map.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "site_map.js").read_text(encoding="utf-8")
    assert "{{ t('sm.col.action') }}" in template
    assert "data-open-risk-review" in template
    assert "nodeByKey.get(button.dataset.openRiskReview)" in script
    assert 'item.textContent.includes(tr("sm.active_test"' in script


def test_site_map_uses_relationship_aware_layers_and_connected_type_clusters():
    script = (ROOT / "scanner" / "static" / "js" / "site_map.js").read_text(encoding="utf-8")
    assert "barycenter" in script
    assert "hiddenToCluster" in script
    assert "groupedEdges" in script
    assert 'node.type === "cluster"' in script
    assert "cluster_count" in script


def test_final_report_persists_module_execution_counts():
    core = (ROOT / "scanner" / "scanner_core.py").read_text(encoding="utf-8")
    assert 'stats["modules_total"] = module_counts["scheduled"]' in core
    assert 'stats["modules_completed"] = module_counts["completed"]' in core
    assert 'stats["modules_failed"] = module_counts["failed"] + module_counts["timed_out"]' in core
    assert 'stats["modules_unstarted"] = module_counts["unstarted"]' in core


def test_site_map_script_uses_a_versioned_cache_buster():
    page = (ROOT / "scanner" / "templates" / "site_map.html").read_text(encoding="utf-8")
    assert "v=20261218-i18n2" in page
    assert "defer></script>" in page
