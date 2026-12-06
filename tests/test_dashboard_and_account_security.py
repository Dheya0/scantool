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
