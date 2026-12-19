# /scanner/main_routes.py

# --- 1. Standard Library Imports ---
import base64
import csv
import hmac
import hashlib
import io
import json
import logging
import os
import random
import re
import secrets
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

# --- 2. Third-Party Imports ---
import pyotp
import qrcode
from flask import (Blueprint, Response, current_app, flash, jsonify,
                   make_response, redirect, render_template, request, session,
                   url_for, abort)
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
# [الإصلاح الحرج 1] استيراد Message الصحيح الخاص بـ Flask-Mail
from flask_mail import Message

# --- 3. Application Imports ---
from . import csrf, db, limiter, mail, oauth, redis_client, main_bp
from .decorators import api_auth_required
from .forms import (ChangePasswordForm, ContactForm, DeleteAccountForm,
                    FindingStatusForm, LoginForm, RegistrationForm,
                    RequestResetForm, ResetPasswordForm, TwoFaForm)
from .models import Scan, User, SiteProfile, Vulnerability
from .site_intelligence import get_site_profile_for_owner
from .critical_route_testing import (
    CriticalRouteTestError,
    validate_critical_route_test_target,
)
from .modules.AIReconModule import AIReconModule
from .scanner_core import EthicalSecurityScannerV7, SEVERITY_SCORES
from .compliance import classify_finding, build_compliance_summary
from .sarif_export import build_sarif_log
from .queueing import (
    enqueue_scan, cancel_queued_scan, reconcile_scan_state,
    get_scan_job_status, ScanQueueError,
)
from .utils import (_prepare_report_context, is_forbidden_target, is_valid_url,
                    logger, send_password_reset_email, confirm_token,
                    send_confirmation_email, validate_scan_options,
                    redact_sensitive_text)
from .captcha import (calculate_captcha, get_client_ip, generate_fingerprint,
                      sign_captcha, verify_captcha)
from .i18n import resolve_lang

def _active_redis_client():
    """Resolve the current app-factory Redis client instead of a stale import-time reference."""
    import scanner as scanner_package
    return scanner_package.redis_client or redis_client


def _service_unavailable_json(message: str):
    """Return a retryable JSON 503 response when scan queue infrastructure is unavailable."""
    response = jsonify({"status": "error", "message": message})
    response.headers["Retry-After"] = "5"
    return response, 503



def _render_report_pdf_with_chromium(rendered_html: str) -> bytes:
    """Render the self-contained report HTML to PDF using the Chromium already in the image."""
    if not isinstance(rendered_html, str) or not rendered_html.strip():
        raise ValueError("The report HTML is empty.")
    if len(rendered_html.encode("utf-8")) > 12 * 1024 * 1024:
        raise ValueError("The report HTML exceeds the PDF rendering size limit.")

    executable = (os.getenv("CHROME_BIN") or "chromium").strip()
    with tempfile.TemporaryDirectory(prefix="ethical-scanner-pdf-") as temp_dir:
        root = Path(temp_dir)
        html_path = root / "report.html"
        pdf_path = root / "report.pdf"
        profile_path = root / "profile"
        html_path.write_text(rendered_html, encoding="utf-8")

        command = [
            executable,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--disable-extensions",
            "--disable-sync",
            "--disable-default-apps",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-pdf-header-footer",
            "--run-all-compositor-stages-before-draw",
            "--virtual-time-budget=1000",
            f"--user-data-dir={profile_path}",
            f"--print-to-pdf={pdf_path}",
            html_path.as_uri(),
        ]
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if process.returncode != 0:
            detail = (process.stderr or process.stdout or "").strip()[-700:]
            raise RuntimeError(
                f"Chromium PDF generation failed with exit code {process.returncode}: {detail}"
            )
        if not pdf_path.is_file():
            raise RuntimeError("Chromium completed without creating a PDF file.")
        pdf_bytes = pdf_path.read_bytes()
        if not pdf_bytes.startswith(b"%PDF-") or len(pdf_bytes) < 100:
            raise RuntimeError("Chromium returned an invalid or empty PDF document.")
        return pdf_bytes



_PRIVATE_ASSESSMENT_ENDPOINTS = {
    "main.scan_progress_route",
    "main.scan_status_route",
    "main.results_route",
    "main.download_report_route",
    "main.export_report_route",
    "main.site_profiles_route",
    "main.site_map_route",
}


def _apply_private_assessment_headers(response):
    """Prevent browsers and intermediary caches from retaining tenant assessment data."""
    response.headers["Cache-Control"] = "private, no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@main_bp.after_request
def _protect_assessment_responses(response):
    if request.endpoint in _PRIVATE_ASSESSMENT_ENDPOINTS:
        return _apply_private_assessment_headers(response)
    return response

# ========================= Public Routes =========================
# [فحص 2026-12 — نتيجة M7] حُذف ثابت CAPTCHA_SECRET الميت (كود مكرر عن captcha.py
# الذي يدير سره بشكل صحيح من البيئة).

@main_bp.route('/')
@limiter.exempt
def index_route():
    context = {"current_year": datetime.now().year}
    if current_user.is_authenticated:
        context['csrf_token_for_form'] = generate_csrf()

        # The dashboard history is strictly tenant-scoped and intentionally
        # bounded; report JSON is read only to build safe summary metadata.
        recent_scans = (
            Scan.query
            .filter_by(user_id=current_user.id)
            .order_by(Scan.created_at.desc())
            .limit(8)
            .all()
        )
        history = []
        for item in recent_scans:
            try:
                report = json.loads(item.results or "{}")
                if not isinstance(report, dict):
                    report = {}
            except (TypeError, ValueError, json.JSONDecodeError):
                report = {}
            findings = report.get("vulnerabilities")
            if not isinstance(findings, list):
                findings = []
            stats = report.get("scan_stats")
            if not isinstance(stats, dict):
                stats = {}
            status = str(item.status or "queued").strip().lower()
            status = {
                "finished": "completed",
                "failed": "error",
                "cancelled": "aborted",
                "canceled": "aborted",
            }.get(status, status)
            history.append({
                "scan_id": item.id,
                "target_url": item.target_url,
                "status": status,
                "created_at": item.created_at.strftime("%Y-%m-%d %H:%M") if item.created_at else "—",
                "finding_count": len(findings),
                "risk_score": report.get("risk_score", 0) or 0,
                "duration": stats.get("duration"),
            })
        context["recent_scans"] = history
    return render_template('index.html', title="Home", **context)


@main_bp.route('/robots.txt')
def robots_txt_route():
    """Publish crawler guidance for public pages; this is not an access-control mechanism."""
    content = """User-agent: *
Allow: /
Disallow: /scan
Disallow: /scan_progress/
Disallow: /scan_status/
Disallow: /results/
Disallow: /download_report/
Disallow: /export_report/
Disallow: /site-map/
Disallow: /api/
Disallow: /profile
Disallow: /setup-2fa
Disallow: /logout
"""
    response = make_response(content)
    response.mimetype = "text/plain"
    response.headers["Cache-Control"] = "public, max-age=3600"
    return response


@main_bp.route('/contact', methods=['GET', 'POST'])
@limiter.limit("5 per hour")
def contact_route():
    form = ContactForm()
    mail_available = all(
        current_app.config.get(key)
        for key in ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD")
    )
    if current_user.is_authenticated and request.method == 'GET':
        form.email.data = current_user.email
        form.name.data = current_user.username

    if form.validate_on_submit():
        if not mail_available:
            flash(
                'إرسال رسائل الدعم غير متاح حاليًا لأن إعدادات SMTP غير مكتملة على الخادم.',
                'warning',
            )
        else:
            try:
                msg = Message(
                    subject=f"Support Message: {form.subject.data}",
                    sender=current_app.config['MAIL_USERNAME'],
                    recipients=[current_app.config.get('SUPPORT_EMAIL') or current_app.config['MAIL_USERNAME']],
                    body=f"From: {form.name.data} <{form.email.data}>\\n\\n{form.message.data}"
                )
                mail.send(msg)
                flash('شكرًا لك! تم إرسال رسالتك بنجاح.', 'success')
                return redirect(url_for('main.contact_route'))
            except Exception as e:
                logger.error("Failed to send contact email (%s).", type(e).__name__, exc_info=True)
                flash('تعذر إرسال الرسالة عبر البريد. تحقق من إعدادات SMTP وحاول مجددًا.', 'danger')

    return render_template(
        'contact.html',
        title='Contact Us',
        form=form,
        mail_available=mail_available,
    )


@main_bp.route('/privacy-policy')
def privacy_policy_route():
    return render_template('privacy_policy.html', title='Privacy Policy')


# ========================= Authentication Routes =========================

@main_bp.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per hour")
def register_route():
    if current_user.is_authenticated:
        return redirect(url_for('main.index_route'))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Temporary free preview has no SMTP delivery. This flag is opt-in and
        # must remain disabled in normal deployments.
        preview_auto_confirm = os.getenv("SCANNER_PREVIEW_AUTO_CONFIRM", "0").strip().lower() in {
            "1", "true", "yes", "on"
        }
        user = User(
            username=form.username.data,
            email=form.email.data.strip().lower(),
            is_email_confirmed=preview_auto_confirm,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        if preview_auto_confirm:
            flash('تم تفعيل حسابك في وضع العرض المؤقت دون تأكيد البريد الإلكتروني.', 'warning')
        else:
            send_confirmation_email(user.email)
            flash('تم إنشاء حسابك بنجاح! الرجاء مراجعة بريدك الإلكتروني للتفعيل.', 'success')
        return redirect(url_for('main.login_route'))

    return render_template('register.html', title='إنشاء حساب', form=form)


@main_bp.route('/confirm/<token>')
def confirm_email_route(token):
    email = confirm_token(token)
    if not email:
        flash('رابط التفعيل غير صالح أو انتهت صلاحيته.', 'danger')
        return redirect(url_for('main.login_route'))

    user = User.query.filter_by(email=email).first_or_404()
    if not user.is_email_confirmed:
        user.is_email_confirmed = True
        db.session.commit()
        flash('تم تأكيد حسابك بنجاح! يمكنك الآن تسجيل الدخول.', 'success')
    else:
        flash('تم تأكيد هذا الحساب بالفعل.', 'info')
    return redirect(url_for('main.login_route'))


@main_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("15 per minute")
def login_route():
    if current_user.is_authenticated:
        return redirect(url_for('main.index_route'))

    form = LoginForm()
    attempts = session.get('login_attempts', 0)
    show_captcha = attempts >= 3

    captcha_question = None
    if show_captcha:
        num1, num2 = random.randint(1, 10), random.randint(1, 10)
        operator = random.choice(['+', '-'])
        if operator == '-':
            num1, num2 = max(num1, num2), min(num1, num2)

        captcha_question = f"{num1} {operator} {num2}"
        answer = calculate_captcha(num1, operator, num2)
        timestamp = int(time.time())
        fingerprint = generate_fingerprint(request)

        session['captcha_sig'] = sign_captcha(answer, timestamp, fingerprint)
        session['captcha_ts'] = timestamp

    if form.validate_on_submit():
        if show_captcha:
            try:
                user_answer = int(form.captcha_answer.data)
            except ValueError:
                user_answer = -999  # قيمة مستحيلة

            stored_sig = session.get('captcha_sig')
            timestamp = session.get('captcha_ts')
            fingerprint = generate_fingerprint(request)

            if not stored_sig or not timestamp or not verify_captcha(user_answer, stored_sig, timestamp, fingerprint):
                flash('إجابة التحقق غير صحيحة.', 'danger')
                return redirect(url_for('main.login_route'))

        login_identifier = form.identifier.data.strip()
        normalized_identifier = login_identifier.casefold()
        user = User.query.filter(
            or_(
                func.lower(User.email) == normalized_identifier,
                func.lower(User.username) == normalized_identifier,
            )
        ).first()
        if user and user.check_password(form.password.data):
            if not user.is_email_confirmed:
                flash('يرجى تأكيد بريدك الإلكتروني قبل تسجيل الدخول.', 'warning')
                return redirect(url_for('main.login_route'))

            session.pop('login_attempts', None)
            session.pop('captcha_sig', None)
            session.pop('captcha_ts', None)

            # إذا كان 2FA مفعل، نرسله لصفحة التحقق بدلاً من تسجيل الدخول فوراً
            if user.is_2fa_enabled:
                session['user_id_for_2fa'] = user.id
                return redirect(url_for('main.verify_2fa_route'))

            login_user(user, remember=form.remember_me.data)
            return redirect(url_for('main.index_route'))

        session['login_attempts'] = attempts + 1
        flash('اسم المستخدم أو البريد الإلكتروني أو كلمة المرور غير صحيحة.', 'danger')
        return redirect(url_for('main.login_route'))

    oauth_extension = current_app.extensions.get('authlib.integrations.flask_client')
    oauth_providers = {
        'google': bool(getattr(oauth_extension, 'google', None)) if oauth_extension else False,
        'github': bool(getattr(oauth_extension, 'github', None)) if oauth_extension else False,
    }
    return render_template(
        'login.html',
        title='تسجيل الدخول',
        form=form,
        show_captcha=show_captcha,
        captcha_question=captcha_question,
        oauth_providers=oauth_providers,
    )


@main_bp.route('/logout', methods=['POST'])
@login_required
def logout_route():
    logout_user()
    flash('تم تسجيل خروجك بنجاح.', 'info')
    return redirect(url_for('main.login_route'))


# ========================= Profile & 2FA Routes =========================

@main_bp.route('/profile', methods=['GET'])
@login_required
def profile_route():
    return render_template(
        'profile.html', title='ملفي الشخصي',
        change_password_form=ChangePasswordForm(),
        delete_account_form=DeleteAccountForm()
    )


@main_bp.route('/profile/change-password', methods=['POST'])
@login_required
def change_password_route():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current_password.data):
            flash('كلمة المرور الحالية غير صحيحة.', 'danger')
        else:
            current_user.set_password(form.new_password.data)
            db.session.commit()
            logout_user()
            flash('تم تحديث كلمة المرور بنجاح! يرجى تسجيل الدخول مرة أخرى.', 'success')
            return redirect(url_for('main.login_route'))
    return redirect(url_for('main.profile_route'))


@main_bp.route('/profile/delete-account', methods=['POST'])
@login_required
def delete_account_route():
    form = DeleteAccountForm()
    if form.validate_on_submit():
        if current_user.check_password(form.password.data):
            user_to_delete = db.session.get(User, current_user.id)
            logout_user()
            db.session.delete(user_to_delete)
            db.session.commit()
            flash('تم حذف حسابك بنجاح.', 'success')
            return redirect(url_for('main.index_route'))
    flash('كلمة المرور غير صحيحة. فشلت عملية حذف الحساب.', 'danger')
    return redirect(url_for('main.profile_route'))


# --- 2FA Management ---
@main_bp.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa_route():
    if current_user.is_2fa_enabled:
        return redirect(url_for('main.profile_route'))

    form = TwoFaForm()
    secret = session.get('2fa_secret') or pyotp.random_base32()
    session['2fa_secret'] = secret

    if form.validate_on_submit():
        if pyotp.TOTP(secret).verify(form.otp.data):
            current_user.otp_secret = secret
            current_user.is_2fa_enabled = True
            db.session.commit()
            session.pop('2fa_secret', None)
            flash('تم تفعيل المصادقة الثنائية بنجاح!', 'success')
            return redirect(url_for('main.profile_route'))
        else:
            flash('الرمز الذي أدخلته غير صحيح. يرجى المحاولة مرة أخرى.', 'danger')

    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=current_user.email, issuer_name="Ethical Scanner")
    img_buffer = io.BytesIO()
    qrcode.make(uri).save(img_buffer)
    qr_code_data = base64.b64encode(img_buffer.getvalue()).decode('ascii')

    return render_template('setup_2fa.html', title='إعداد 2FA', qr_code=qr_code_data, form=form)


@main_bp.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa_route():
    user_id = session.get('user_id_for_2fa')
    if not user_id: return redirect(url_for('main.login_route'))

    user = db.session.get(User, user_id)
    if not user:
        session.pop('user_id_for_2fa', None)
        flash('حدث خطأ غير متوقع، يرجى إعادة تسجيل الدخول.', 'danger')
        return redirect(url_for('main.login_route'))

    form = TwoFaForm()
    if form.validate_on_submit():
        if user.otp_secret and pyotp.TOTP(user.otp_secret).verify(form.otp.data):
            session.pop('user_id_for_2fa', None)
            login_user(user, remember=True)
            flash('تم التحقق بنجاح!', 'success')
            next_page = request.args.get('next')
            if (
                next_page
                and next_page.startswith('/')
                and not next_page.startswith('//')
                and '\\' not in next_page
            ):
                return redirect(next_page)
            return redirect(url_for('main.index_route'))
        else:
            flash('الرمز الذي أدخلته غير صحيح.', 'danger')

    return render_template('verify_2fa.html', title='التحقق الثنائي', form=form)


@main_bp.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa_route():
    # Disabling a second factor is a sensitive account-security action.
    password = request.form.get('current_password', '')
    otp = request.form.get('otp', '').strip()

    if not current_user.is_2fa_enabled or not current_user.otp_secret:
        flash('المصادقة الثنائية غير مفعّلة على هذا الحساب.', 'info')
        return redirect(url_for('main.profile_route'))

    if not current_user.check_password(password):
        flash('كلمة المرور الحالية غير صحيحة؛ لم يتم تعطيل المصادقة الثنائية.', 'danger')
        return redirect(url_for('main.profile_route'))

    if not otp or not pyotp.TOTP(current_user.otp_secret).verify(otp, valid_window=1):
        flash('رمز المصادقة الحالي غير صحيح؛ لم يتم تعطيل المصادقة الثنائية.', 'danger')
        return redirect(url_for('main.profile_route'))

    current_user.is_2fa_enabled = False
    current_user.otp_secret = None
    db.session.commit()
    flash('تم تعطيل المصادقة الثنائية بعد إعادة التحقق من هويتك.', 'success')
    return redirect(url_for('main.profile_route'))


# =========================== Password Reset ===========================

@main_bp.route("/request-reset", methods=['GET', 'POST'])
@limiter.limit("5 per 15 minutes")
def request_reset_route():
    if current_user.is_authenticated:
        return redirect(url_for('main.index_route'))
    form = RequestResetForm()
    mail_available = all(
        current_app.config.get(key)
        for key in ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD")
    )
    if form.validate_on_submit():
        email = (form.email.data or "").strip().lower()
        user = User.query.filter_by(email=email).first()
        if not mail_available:
            # Do not generate or reveal reset links in a public preview without
            # mailbox verification. The preview must fail closed.
            flash(
                "استعادة كلمة المرور غير متاحة حاليًا: خدمة البريد SMTP غير مهيأة على النسخة التجريبية.",
                "warning",
            )
        else:
            if user:
                send_password_reset_email(user.email)
            flash(
                "إذا كان الحساب موجودًا، فستصل تعليمات إعادة التعيين إلى بريده الإلكتروني.",
                "info",
            )
        return redirect(url_for('main.login_route'))
    return render_template(
        'request_reset.html',
        title='طلب إعادة تعيين كلمة المرور',
        form=form,
        mail_available=mail_available,
    )


@main_bp.route("/reset-password/<token>", methods=['GET', 'POST'])
def reset_password_route(token):
    if current_user.is_authenticated:
        return redirect(url_for('main.index_route'))

    email = confirm_token(token, salt='password-reset-salt', expiration=1800)
    if not email:
        flash('الرمز غير صالح أو انتهت صلاحيته.', 'warning')
        return redirect(url_for('main.request_reset_route'))

    user = User.query.filter_by(email=email).first_or_404()
    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.set_password(form.password.data)
        db.session.commit()
        flash('تم تحديث كلمة مرورك بنجاح! يمكنك الآن تسجيل الدخول.', 'success')
        return redirect(url_for('main.login_route'))

    return render_template('reset_password.html', title='إعادة تعيين كلمة المرور', form=form)


# ========================= Scanner Routes =========================

@main_bp.route('/scan', methods=['POST'])
@login_required
@limiter.limit("5 per 10 minutes")
def scan_route():
    is_async_request = request.headers.get("X-Requested-With", "").lower() == "xmlhttprequest"

    def scan_error(message, status_code=400):
        if is_async_request:
            return jsonify({"status": "error", "message": message}), status_code
        flash(message, "danger")
        return redirect(url_for('main.index_route'))

    try:
        options = validate_scan_options(request.form)
        target_url = options['target_url']
    except ValueError as exc:
        return scan_error(str(exc), 400)

    scan_id = str(uuid.uuid4())
    try:
        new_scan = Scan(
            id=scan_id,
            target_url=target_url,
            user_id=current_user.id,
            status='queued'
        )
        db.session.add(new_scan)
        db.session.commit()

        # Scan execution is owned by the durable RQ worker, never by a Flask
        # request/daemon thread. Secrets in options are Fernet-encrypted in Redis.
        enqueue_scan(scan_id, target_url, str(current_user.id), options)

        progress_url = url_for('main.scan_progress_route', scan_id=scan_id)
        if is_async_request:
            return jsonify({
                "status": "queued",
                "scan_id": scan_id,
                "progress_url": progress_url,
            }), 202
        flash(f"تم إرسال الفحص إلى طابور التنفيذ: {target_url}", "success")
        return redirect(progress_url)

    except ScanQueueError as exc:
        db.session.rollback()
        scan = db.session.get(Scan, scan_id)
        if scan:
            scan.status = 'error'
            db.session.commit()
        logger.error("Unable to queue scan %s: %s", scan_id, exc)
        message = "تعذر إرسال الفحص إلى عامل التنفيذ. تحقق من Redis ومفتاح تشفير مهام الفحص."
        if is_async_request:
            return _service_unavailable_json(message)
        flash(message, "danger")
        return redirect(url_for('main.index_route'))
    except Exception as exc:
        db.session.rollback()
        logger.critical("Failed to create scan %s for %s: %s", scan_id, target_url, exc, exc_info=True)
        message = "حدث خطأ غير متوقع أثناء إنشاء مهمة الفحص. راجع سجلات الخادم."
        if is_async_request:
            return jsonify({"status": "error", "message": message}), 500
        flash(message, "danger")
        return redirect(url_for('main.index_route'))


def _resolve_scan_status(database_status, redis_status):
    """Resolve stale queue cache state against the authoritative persisted scan row."""
    aliases = {
        "finished": "completed",
        "failed": "error",
        "canceled": "aborted",
        "cancelled": "aborted",
    }

    def normalize(value):
        normalized = str(value or "").strip().lower()
        return aliases.get(normalized, normalized)

    database_state = normalize(database_status)
    redis_state = normalize(redis_status)
    terminal_states = {"completed", "partial", "error", "aborted"}

    # The database is committed before the worker publishes its terminal Redis
    # event. If Redis is left at "queued"/"running", never hide the final report.
    if database_state in terminal_states:
        return database_state
    if redis_state in terminal_states:
        return redis_state

    rank = {
        "": -1,
        "queued": 0,
        "deferred": 1,
        "scheduled": 1,
        "started": 2,
        "running": 2,
    }
    if rank.get(redis_state, -1) > rank.get(database_state, -1):
        return redis_state
    return database_state or redis_state or "queued"


def _decode_scan_status_json_field(info, key, expected_type, default):
    """Decode an optional Redis status field without making progress polling fragile."""
    raw = info.get(key) if isinstance(info, dict) else None
    if raw is None or raw == "":
        return default
    if isinstance(raw, expected_type):
        return raw
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return default
    if not isinstance(raw, str):
        return default
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return default
    return decoded if isinstance(decoded, expected_type) else default


def _safe_scan_status_module_names(values):
    """Return bounded, deduplicated engine identifiers from string or metadata arrays."""
    if not isinstance(values, list):
        return []
    names = []
    seen = set()
    for item in values[:500]:
        name = item if isinstance(item, str) else item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str):
            continue
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name) or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def _safe_scan_status_module_states(values):
    """Only expose known engine lifecycle states and bounded class identifiers."""
    allowed_states = {
        "queued", "running", "completed", "partial", "cached", "failed",
        "skipped", "timed_out", "cancelled", "unstarted",
    }
    if not isinstance(values, dict):
        return {}
    safe = {}
    for name, state in list(values.items())[:500]:
        if (
            isinstance(name, str)
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name)
            and isinstance(state, str)
            and state in allowed_states
        ):
            safe[name] = state
    return safe


def _safe_scan_status_module_details(values, allowed_names):
    """Keep short owner-visible diagnostics while redacting authentication material."""
    if not isinstance(values, dict):
        return {}
    safe = {}
    for name in allowed_names:
        detail = values.get(name)
        if isinstance(detail, str) and detail:
            safe[name] = redact_sensitive_text(detail, max_length=180)
    return safe


def _safe_scan_status_module_execution_records(values, allowed_names):
    """Expose bounded queue/worker timestamps and safe reason codes for each module."""
    if not isinstance(values, dict):
        return {}
    allowed_statuses = {
        "queued", "running", "completed", "partial", "cached",
        "failed", "skipped", "timed_out", "cancelled",
    }
    safe = {}
    for name in allowed_names:
        record = values.get(name)
        if not isinstance(record, dict):
            continue
        status = record.get("status")
        if not isinstance(status, str) or status not in allowed_statuses:
            continue
        entry = {"status": status}
        for field in ("queued_at", "started_at", "finished_at"):
            stamp = record.get(field)
            if isinstance(stamp, str):
                entry[field] = stamp[:48]
        duration = record.get("duration_seconds")
        if isinstance(duration, (int, float)) and not isinstance(duration, bool) and 0 <= duration <= 86400:
            entry["duration_seconds"] = round(float(duration), 3)
        reason_code = record.get("reason_code")
        if isinstance(reason_code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", reason_code):
            entry["reason_code"] = reason_code
        reason = record.get("reason")
        if isinstance(reason, str) and reason:
            entry["reason"] = redact_sensitive_text(reason, max_length=180)
        safe[name] = entry
    return safe


def _safe_scan_status_reason_entries(items, name_field, include_phase=False):
    """Expose module identifiers and bounded reason codes, never exception payloads."""
    if not isinstance(items, list):
        return []
    safe = []
    seen = set()
    for item in items[:200]:
        if not isinstance(item, dict):
            continue
        name = item.get(name_field)
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name)
            or name in seen
        ):
            continue
        seen.add(name)
        reason = item.get("reason")
        entry = {
            name_field: name,
            "reason": reason[:96] if isinstance(reason, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", reason) else "not_scheduled",
        }
        error_type = item.get("error_type")
        if isinstance(error_type, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", error_type):
            entry["error_type"] = error_type
        if include_phase:
            phase = item.get("phase")
            entry["phase"] = str(phase)[:24] if phase is not None else ""
        safe.append(entry)
    return safe


@main_bp.route('/scan_status/<scan_id>')
@login_required
@limiter.limit("200 per minute")
def scan_status_route(scan_id):
    """Return reconciled scan status; the persisted report wins over stale cache state."""
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.user_id != current_user.id:
        return jsonify({'status': 'error', 'message': 'Access denied'}), 403

    reconcile_scan_state(scan)

    # The factory may reconnect Redis after this blueprint was imported.
    status_redis = _active_redis_client()

    info = {}
    log = []
    try:
        if status_redis is not None:
            pipe = status_redis.pipeline()
            pipe.hgetall(f"scan:{scan_id}")
            pipe.lrange(f"scan_log:{scan_id}", -200, -1)
            redis_data, log = pipe.execute()
            if redis_data:
                info = redis_data
    except Exception:
        logger.exception("Redis status read failed for scan %s; falling back to PostgreSQL.", scan_id)

    database_status = str(scan.status or "queued").strip().lower()
    redis_status = info.get("status", "")
    status = _resolve_scan_status(database_status, redis_status)
    is_finished = status in {"completed", "partial", "error", "aborted"}

    # RQ can own a job before the scanner has published its first Redis progress
    # update. Reflect that real worker pickup instead of leaving the UI at "queued".
    rq_job_status = "not_checked"
    if status == "queued":
        rq_job_status = get_scan_job_status(scan_id)
        if rq_job_status == "started":
            status = "running"
            if str(info.get("phase") or "").strip().lower() in {"", "queued"}:
                info["phase"] = "Worker Initializing"

    # Repair stale Redis state from the committed Scan row. This keeps other
    # clients and subsequent progress reads consistent after a worker succeeds.
    if is_finished and redis_status != status and status_redis is not None:
        try:
            cache_update = {
                "status": status,
                "phase": "Finalized" if status != "error" else "Worker Error",
                "finished_at_epoch": info.get("finished_at_epoch") or time.time(),
            }
            if status in {"completed", "partial", "error", "aborted"}:
                cache_update["progress"] = 100
            status_redis.hset(f"scan:{scan_id}", mapping=cache_update)
            info.update(cache_update)
            terminal_note = (
                f"[STATE SYNC] Persisted scan state reconciled as {status}; "
                "the cached queue state was stale."
            )
            if terminal_note not in log:
                log = list(log or []) + [terminal_note]
        except Exception:
            logger.exception("Unable to repair stale Redis state for scan %s.", scan_id)

    results_url = url_for('main.results_route', scan_id=scan_id) if is_finished else None

    try:
        report = json.loads(scan.results or "{}")
        if not isinstance(report, dict):
            report = {}
    except (json.JSONDecodeError, TypeError):
        report = {}
    scan_stats = report.get("scan_stats")
    if not isinstance(scan_stats, dict):
        scan_stats = {}

    def integer_metric(cache_key, report_key, default=0):
        value = info.get(cache_key)
        if value in (None, ""):
            value = scan_stats.get(report_key, default)
        try:
            return max(0, int(float(value or 0)))
        except (TypeError, ValueError, OverflowError):
            return default

    try:
        started_at = float(info.get("started_at_epoch") or scan_stats.get("start_time") or 0)
        queued_at = float(info.get("queued_at_epoch") or 0)
        finished_at = float(info.get("finished_at_epoch") or scan_stats.get("end_time") or 0)
    except (TypeError, ValueError, OverflowError):
        started_at = queued_at = finished_at = 0.0

    if started_at > 0 and is_finished and finished_at <= 0:
        finished_at = started_at
    elapsed_end = finished_at if is_finished and finished_at > 0 else time.time()
    elapsed_seconds = max(0, int(elapsed_end - started_at)) if started_at > 0 else 0
    if elapsed_seconds == 0 and is_finished:
        duration = scan_stats.get("duration")
        if isinstance(duration, str):
            try:
                elapsed_seconds = max(0, int(float(duration.strip().split()[0])))
            except (ValueError, IndexError):
                pass

    queue_wait_seconds = (
        max(0, int((started_at or time.time()) - queued_at))
        if queued_at > 0 else 0
    )

    vulnerabilities = report.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        vulnerabilities = []
    progress = 100 if is_finished else integer_metric("progress", "progress", 0)
    phase = "Finalized" if is_finished else info.get("phase", "Queued" if status == "queued" else "Processing")

    if is_finished and not log:
        log = [f"[STATE] Scan finished with status {status}; persisted report is available."]

    return jsonify({
        'status': status,
        'progress': progress,
        'elapsed_seconds': elapsed_seconds,
        'queue_wait_seconds': queue_wait_seconds,
        'phase': phase,
        'worker_state': rq_job_status,
        'log': log,
        'results_url': results_url,
        # The live progress page polls this route (not the REST API status
        # endpoint), so publish the full engine plan/state on this response too.
        'available_modules': _safe_scan_status_module_names(
            _decode_scan_status_json_field(info, "available_modules", list, [])
        ),
        'scheduled_modules': _safe_scan_status_module_names(
            _decode_scan_status_json_field(info, "scheduled_modules", list, [])
        ),
        'selected_modules': _safe_scan_status_module_names(
            _decode_scan_status_json_field(info, "selected_modules", list, [])
        ),
        'auto_enabled_modules': _safe_scan_status_module_names(
            _decode_scan_status_json_field(info, "auto_enabled_modules", list, [])
        ),
        'passive_observers': _safe_scan_status_module_names(
            _decode_scan_status_json_field(info, "passive_observers", list, [])
        ),
        'registry_healthy': str(info.get("registry_healthy", "0")) == "1",
        'registry_import_failures': _safe_scan_status_reason_entries(
            _decode_scan_status_json_field(info, "registry_import_failures", list, []),
            "module",
        ),
        'rejected_modules': _safe_scan_status_reason_entries(
            _decode_scan_status_json_field(info, "rejected_modules", list, []),
            "name",
            include_phase=True,
        ),
        'module_states': _safe_scan_status_module_states(
            _decode_scan_status_json_field(info, "module_states", dict, {})
        ),
        'module_state_details': _safe_scan_status_module_details(
            _decode_scan_status_json_field(info, "module_state_details", dict, {}),
            _safe_scan_status_module_names(
                _decode_scan_status_json_field(info, "scheduled_modules", list, [])
            ),
        ),
        'module_execution_records': _safe_scan_status_module_execution_records(
            _decode_scan_status_json_field(info, "module_execution_records", dict, {}),
            _safe_scan_status_module_names(
                _decode_scan_status_json_field(info, "scheduled_modules", list, [])
            ),
        ),
        'live_stats': {
            'requests_made': integer_metric('requests_made', 'requests_made'),
            'requests_blocked': integer_metric('requests_blocked', 'requests_blocked'),
            'network_operations': integer_metric('network_operations', 'network_operations'),
            'max_network_operations': integer_metric('max_network_operations', 'max_network_operations'),
            'max_duration_seconds': integer_metric('max_duration_seconds', 'max_duration_seconds'),
            'network_rate_per_second': info.get('network_rate_per_second', '5'),
            'network_rate_burst': info.get('network_rate_burst', '10'),
            'rate_limit_waits': integer_metric('rate_limit_waits', 'rate_limit_waits'),
            'resource_budget_exhausted': info.get('resource_budget_exhausted', scan_stats.get('resource_budget_exhausted', '')),
            'modules_total': integer_metric('modules_total', 'modules_total'),
            'modules_completed': integer_metric('modules_completed', 'modules_completed'),
            'modules_cached': integer_metric('modules_cached', 'modules_cached'),
            'modules_failed': integer_metric('modules_failed', 'modules_failed'),
            'modules_active': integer_metric('modules_active', 'modules_active'),
            'vulnerabilities_found': integer_metric('vulnerabilities_found', 'vulnerabilities_found', len(vulnerabilities)) or len(vulnerabilities),
            'errors_encountered': integer_metric('errors_encountered', 'errors_encountered')
        }
    })


@main_bp.route('/abort_scan/<scan_id>', methods=['POST'])
@login_required
def abort_scan_route(scan_id):
    """Cancel a queued job immediately or signal cooperative cancellation to a running worker."""
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.user_id != current_user.id:
        return jsonify({'status': 'error'}), 403

    if scan.status in ('completed', 'partial', 'error', 'aborted'):
        return jsonify({'status': 'already_finished', 'scan_status': scan.status}), 409

    active_redis = _active_redis_client()
    if active_redis is None:
        return _service_unavailable_json("Queue service unavailable.")

    try:
        cancelled_before_start = cancel_queued_scan(scan_id)
        if cancelled_before_start:
            try:
                previous_results = json.loads(scan.results or "{}")
            except (json.JSONDecodeError, TypeError):
                previous_results = {}
            consent_metadata = (
                previous_results.get("critical_route_test")
                if isinstance(previous_results, dict) else None
            )
            scan.status = 'aborted'
            aborted_results = {
                'scan_id': scan_id,
                'target': scan.target_url,
                'scan_time': datetime.now(timezone.utc).isoformat(),
                'vulnerabilities': [],
                'risk_score': 0,
                'scan_stats': {
                    'status': 'aborted',
                    'terminal_outcome': 'cancelled',
                    'reason': 'Cancelled before execution',
                    'termination': {
                        'reason_code': 'cancelled_before_worker_start',
                        'reason': 'The scan was cancelled before a worker began execution.',
                        'recorded_at': datetime.now(timezone.utc).isoformat(),
                    },
                }
            }
            try:
                from .engine_contracts import finalize_pipeline
                finalize_pipeline(
                    aborted_results,
                    'cancelled',
                    reason_code='cancelled_before_worker_start',
                    reason='The scan was cancelled before a worker began execution.',
                )
            except Exception:
                logger.exception("Unable to finalize pipeline metadata for queued cancellation.")
            if isinstance(consent_metadata, dict):
                aborted_results["critical_route_test"] = consent_metadata
            scan.results = json.dumps(aborted_results, ensure_ascii=False)
            db.session.commit()
            if isinstance(consent_metadata, dict):
                from .tasks import _update_critical_route_audit
                _update_critical_route_audit(
                    current_app._get_current_object(),
                    scan_id,
                    {
                        "critical_route_parent_scan_id": consent_metadata.get("parent_scan_id"),
                        "critical_route_asset_key": consent_metadata.get("route_asset_key"),
                    },
                    "aborted",
                )
            active_redis.hset(f"scan:{scan_id}", "status", "aborted")
            active_redis.rpush(f"scan_log:{scan_id}", "[USER ACTION] Cancelled before worker start.")
            active_redis.ltrim(f"scan_log:{scan_id}", -200, -1)
            return jsonify({'status': 'success', 'scan_status': 'aborted'})

        active_redis.hset(f"scan:{scan_id}", 'status', 'aborted')
        active_redis.rpush(
            f"scan_log:{scan_id}",
            "[USER ACTION] Cooperative cancellation requested; worker will persist collected results."
        )
        active_redis.ltrim(f"scan_log:{scan_id}", -200, -1)
        return jsonify({'status': 'success', 'scan_status': 'aborting'})
    except Exception as exc:
        current_app.logger.exception("Unable to abort scan %s: %s", scan_id, exc)
        return _service_unavailable_json("Unable to request scan cancellation.")


@main_bp.route('/results/<scan_id>')
@login_required
def results_route(scan_id):
    """Render the persisted report without blocking a web worker while waiting for data."""
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.user_id != current_user.id:
        abort(404)

    # Reconcile the durable job first. A committed terminal database state wins
    # over stale Redis state, matching the live-status endpoint.
    reconcile_scan_state(scan)
    db.session.refresh(scan)
    redis_status = ""
    try:
        active_redis = _active_redis_client()
        if active_redis is not None:
            redis_status = active_redis.hget(f"scan:{scan_id}", "status") or ""
    except Exception:
        logger.debug("Unable to read cached status for report %s; using PostgreSQL.", scan_id, exc_info=True)

    status = _resolve_scan_status(scan.status, redis_status)
    if status not in {"completed", "partial", "error", "aborted"}:
        return redirect(url_for("main.scan_progress_route", scan_id=scan_id))

    report_warning = None
    try:
        results = json.loads(scan.results or "{}")
        if not isinstance(results, dict):
            raise ValueError("Persisted report is not a JSON object.")
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Results Parse Error for scan %s: %s", scan_id, exc)
        results = {}

    if not results:
        report_warning = "تعذر تحميل التقرير المحفوظ بالكامل. البيانات المعروضة أدناه قد تكون غير مكتملة."
        results = {
            "scan_id": scan.id,
            "target": scan.target_url,
            "scan_time": scan.created_at.isoformat() if scan.created_at else datetime.now(timezone.utc).isoformat(),
            "risk_score": 0,
            "vulnerabilities": [],
            "scan_stats": {},
        }

    vulnerabilities = results.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        vulnerabilities = []
        report_warning = report_warning or "قائمة النتائج الفنية غير صالحة في التقرير المحفوظ."
    results["vulnerabilities"] = [item for item in vulnerabilities if isinstance(item, dict)]
    results["scan_id"] = results.get("scan_id") or scan.id
    results["target"] = results.get("target") or scan.target_url
    scan_stats = results.get("scan_stats")
    if not isinstance(scan_stats, dict):
        scan_stats = {}
    scan_stats["status"] = status
    results["scan_stats"] = scan_stats
    results["vulnerabilities"].sort(
        key=lambda item: SEVERITY_SCORES.get(str(item.get("severity") or "").title(), 0),
        reverse=True,
    )

    if status == "error":
        report_warning = report_warning or "توقف الفحص بسبب خطأ؛ النتائج المتاحة جزئية ولا تمثل تغطية كاملة."
    elif status == "aborted":
        report_warning = report_warning or "أُوقف الفحص قبل اكتماله؛ النتائج المتاحة جزئية."
    elif status == "partial":
        report_warning = report_warning or "اكتمل الفحص بحالة جزئية؛ راجع فجوات التغطية والمحركات التي لم تُنفّذ قبل اعتماد النتيجة."
    elif not results["vulnerabilities"]:
        report_warning = report_warning or "لم تُرصد ثغرات ضمن نطاق واختبارات هذه الجلسة. هذا لا يثبت خلو التطبيق بالكامل."

    discovery = results.get("context", {})
    discovery = discovery if isinstance(discovery, dict) else {}
    modern = discovery.get("modern_attack_surface_inventory", {})
    modern = modern if isinstance(modern, dict) else {}
    browser_graph = discovery.get("browser_workflow_graph", {})
    browser_graph = browser_graph if isinstance(browser_graph, dict) else {}

    def collection_count(value):
        if isinstance(value, (list, tuple, set, dict)):
            return len(value)
        return 1 if isinstance(value, str) and value else 0

    report_coverage = {
        "pages": collection_count(discovery.get("urls_found", [])),
        "forms": collection_count(discovery.get("forms_found", [])),
        "interesting_paths": collection_count(discovery.get("interesting_paths", [])),
        "javascript_endpoints": collection_count(discovery.get("js_endpoints", [])),
        "api_endpoints": collection_count(discovery.get("apis_found", [])),
        "static_assets": collection_count(discovery.get("asset_references", [])),
        "network_observations": collection_count(discovery.get("browser_network_observations", [])),
        "technologies": collection_count(discovery.get("technologies", {})),
        "api_contracts": collection_count(modern.get("api_documentation", [])),
        "source_maps": collection_count(modern.get("source_maps", [])),
        "graphql_schemas": collection_count(discovery.get("graphql_schema_inventory", [])),
        "browser_flows": collection_count(browser_graph.get("flows", [])),
    }

    sensitive_segment = re.compile(
        r"(?i)(?:token|secret|password|passwd|session|authorization|email|phone|reset|csrf|otp|credential)"
    )
    uuid_segment = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f-]{27,}$")
    long_number_segment = re.compile(r"^\d{7,}$")
    opaque_segment = re.compile(r"(?i)^[0-9a-f]{32,}$")

    def safe_surface_path(value):
        if isinstance(value, dict):
            value = (
                value.get("url") or value.get("endpoint")
                or value.get("target_url") or value.get("locator")
                or value.get("path") or ""
            )
        if not isinstance(value, str) or not value.strip():
            return ""
        try:
            parsed = urlsplit(value.strip())
        except ValueError:
            return ""
        path = parsed.path if parsed.scheme or parsed.netloc else value.split("?", 1)[0].split("#", 1)[0]
        safe_parts = []
        for part in path.split("/"):
            if not part or part == ".":
                continue
            if (
                sensitive_segment.search(part)
                or uuid_segment.fullmatch(part)
                or long_number_segment.fullmatch(part)
                or opaque_segment.fullmatch(part)
            ):
                part = "{value}"
            elif len(part) > 60:
                part = part[:36] + "…"
            safe_parts.append(part)
        return ("/" + "/".join(safe_parts))[:220] or "/"

    def surface_items(value):
        if isinstance(value, str):
            return [value] if value else []
        if isinstance(value, dict):
            return list(value.values())
        if isinstance(value, (list, tuple, set)):
            return list(value)
        return []

    def safe_surface_list(value, limit=24):
        safe_items = sorted({
            path for path in (safe_surface_path(item) for item in surface_items(value))
            if path
        })
        return safe_items[:limit]

    report_surface = {
        "pages": safe_surface_list(discovery.get("urls_found", [])),
        "interesting_paths": safe_surface_list(discovery.get("interesting_paths", [])),
        "api_endpoints": safe_surface_list(
            surface_items(discovery.get("apis_found", []))
            + surface_items(discovery.get("js_endpoints", []))
        ),
        "static_assets": safe_surface_list(discovery.get("asset_references", [])),
        "forms": [],
        "technologies": sorted(
            str(name)[:80]
            for name in (discovery.get("technologies", {}) or {}).keys()
        )[:30] if isinstance(discovery.get("technologies", {}), dict) else [],
    }
    for form in surface_items(discovery.get("forms_found", []))[:24]:
        if not isinstance(form, dict):
            continue
        fields = form.get("fields") or form.get("inputs") or form.get("parameters") or []
        field_count = len(fields) if isinstance(fields, (list, tuple, set, dict)) else 0
        report_surface["forms"].append({
            "path": safe_surface_path(form),
            "method": str(form.get("method") or "unknown").upper()[:10],
            "field_count": field_count,
        })

    def safe_metric(*keys):
        for key in keys:
            value = scan_stats.get(key)
            try:
                if value not in (None, ""):
                    return max(0, int(float(value)))
            except (TypeError, ValueError, OverflowError):
                continue
        return None

    report_metrics = {
        "requests_made": safe_metric("requests_made", "total_requests", "requests"),
        "modules_total": safe_metric("modules_total", "total_modules"),
        "modules_completed": safe_metric("modules_completed", "completed_modules"),
        "modules_failed": safe_metric("modules_failed", "failed_modules"),
        "modules_skipped": safe_metric("modules_skipped", "skipped_modules"),
        "modules_unstarted": safe_metric("modules_unstarted", "unstarted_modules"),
        "duration": str(scan_stats.get("duration") or "")[:80],
    }

    lang = resolve_lang(request.args.get("lang"))
    context = _prepare_report_context(results, lang)
    context["scan_status"] = status
    context["report_warning"] = report_warning
    context["report_coverage"] = report_coverage
    context["report_metrics"] = report_metrics
    context["report_surface"] = report_surface
    # [الامتثال] ملخص تغطية OWASP Top 10 (2021) وWSTG لنتائج هذه الجلسة.
    context["compliance_summary"] = build_compliance_summary(results["vulnerabilities"])
    return render_template("results.html", **context)


@main_bp.route('/sites')
@login_required
def site_profiles_route():
    """List persistent site maps belonging to the signed-in account."""
    profiles = (
        SiteProfile.query
        .filter_by(owner_id=current_user.id)
        .order_by(SiteProfile.updated_at.desc())
        .limit(200)
        .all()
    )
    items = []
    for profile in profiles:
        try:
            graph = json.loads(profile.graph_json or "{}")
        except (TypeError, ValueError):
            graph = {}
        items.append({
            "profile": profile,
            "summary": graph.get("summary", {}) if isinstance(graph, dict) else {},
        })
    return render_template("site_profiles.html", site_profiles=items)


@main_bp.route('/site-map/<int:profile_id>')
@login_required
def site_map_route(profile_id):
    """Render an interactive map only for a site profile owned by this account."""
    site_profile = get_site_profile_for_owner(current_user.id, profile_id)
    if site_profile is None:
        abort(404)
    return render_template(
        "site_map.html",
        site_profile=site_profile,
        active_test_url=url_for("main.critical_route_active_test_route", profile_id=profile_id),
        active_test_csrf_token=generate_csrf(),
    )


@main_bp.route('/site-map/<int:profile_id>/active-test', methods=['POST'])
@login_required
@limiter.limit("5 per 10 minutes")
def critical_route_active_test_route(profile_id):
    """Queue a separately authorized, non-destructive test limited to one inventoried route."""
    if request.form.get("authorization_confirmed") != "yes":
        flash("لم يتم بدء الاختبار: يجب تأكيد امتلاك الموقع أو وجود تفويض كتابي ساري.", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))
    if request.form.get("risk_acknowledged") != "yes":
        flash("لم يتم بدء الاختبار: يجب الإقرار بمخاطر إرسال طلبات اختبار نشطة.", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))
    if request.form.get("typed_confirmation", "").strip() != "AUTHORIZE ACTIVE TEST":
        flash("لم يتم بدء الاختبار: عبارة التأكيد غير مطابقة.", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))

    profile = db.session.execute(
        db.select(SiteProfile).where(
            SiteProfile.id == int(profile_id),
            SiteProfile.owner_id == current_user.id,
        )
    ).scalar_one_or_none()
    if profile is None:
        abort(404)

    try:
        graph = json.loads(profile.graph_json or "{}")
    except (TypeError, ValueError):
        graph = {}
    route_key = str(request.form.get("route_key") or "").strip()
    candidate_url = str(request.form.get("target_url") or "").strip()
    try:
        selected = validate_critical_route_test_target(
            graph, profile.canonical_origin, route_key, candidate_url
        )
    except CriticalRouteTestError as exc:
        flash(f"تم رفض الاختبار النشط: {exc}", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))

    source_scan = db.session.get(Scan, profile.last_scan_id) if profile.last_scan_id else None
    if source_scan is None or source_scan.user_id != current_user.id or source_scan.status != "completed":
        flash("لا يمكن التحقق من فحص المصدر المرتبط بالخريطة. أعد تشغيل فحص اكتشاف مكتمل أولاً.", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))

    try:
        source_results = json.loads(source_scan.results or "{}")
    except (TypeError, ValueError):
        source_results = {}
    if not isinstance(source_results, dict):
        source_results = {}
    audit_entries = source_results.setdefault("critical_route_active_tests", [])
    if not isinstance(audit_entries, list):
        audit_entries = []
        source_results["critical_route_active_tests"] = audit_entries

    # Avoid duplicate queueing while an identical route test is still pending or running.
    for existing in audit_entries[-50:]:
        if not isinstance(existing, dict) or existing.get("route_asset_key") != route_key:
            continue
        child = db.session.get(Scan, str(existing.get("scan_id") or "")) if existing.get("scan_id") else None
        if child is not None and child.user_id == current_user.id and child.status in {"queued", "running", "scanning"}:
            flash("يوجد اختبار نشط قيد التنفيذ لهذا المسار بالفعل.", "warning")
            return redirect(url_for("main.scan_progress_route", scan_id=child.id))

    scan_id = str(uuid.uuid4())
    target_url = candidate_url
    try:
        options = validate_scan_options({
            "target_url": target_url,
            "authorization": True,
            "thread_count": 5,
            "max_depth": 1,
            "timeout": 10,
            "max_network_operations": 120,
            "max_duration_seconds": 300,
            "max_cpu_seconds": 180,
            "max_memory_mb": 256,
            "scope_domains": selected["host"],
            "scope_paths": [selected["request_path"]],
            "site_intelligence_enabled": False,
            "modules": [
                "UniversalCrawlerModule",
                "UniversalApplicationSurfaceModule",
                "SQLInjectionModuleV5",
                "XSSModuleV5",
                "AdaptiveBehaviorModule",
                "SecurityHeadersModule",
                "InformationDisclosureModule",
            ],
        })
        # This workflow never selects destructive/state-transition modules.
        # The central safe-request policy remains enabled for every target request.
        options["assessment_mode"] = "adaptive"
        options["scope_paths"] = [selected["request_path"]]
        options["scope_hosts_exact"] = True
        # Disable aiohttp and browser crawling: the shared URL-aware policy
        # enforces exact path scope for each Requests-based target operation.
        options["async_crawl"] = False
        options["dynamic_analysis"] = "off"
        options["site_intelligence_enabled"] = False
        options["adaptive_discovery"] = True
        options["critical_route_test"] = True
        options["require_explicit_read_only_post"] = True
        options["critical_route_parent_scan_id"] = source_scan.id
        options["critical_route_asset_key"] = route_key
        options["critical_route_inputs"] = selected["observed_forms"]

        child_scan = Scan(
            id=scan_id,
            target_url=target_url,
            user_id=current_user.id,
            status="queued",
            results=json.dumps({
                "scan_id": scan_id,
                "target": target_url,
                "critical_route_test": {
                    "parent_scan_id": source_scan.id,
                    "route_asset_key": route_key,
                },
            }, ensure_ascii=False),
        )
        audit_entry = {
            "scan_id": scan_id,
            "source_scan_id": source_scan.id,
            "route_asset_key": route_key,
            "route_locator": selected["locator"],
            "route_risk": selected["route_risk"],
            "route_risk_categories": selected["route_risk_categories"],
            "authorized_by_user_id": int(current_user.id),
            "authorized_at": datetime.now(timezone.utc).isoformat(),
            "authorization_basis": "user_attested_site_owner_or_written_permission",
            "acknowledgement_version": "critical-route-active-test-v1",
            "acknowledgements": {
                "permission_confirmed": True,
                "risk_acknowledged": True,
                "typed_confirmation": "AUTHORIZE ACTIVE TEST",
            },
            "execution_profile": "bounded_non_destructive_active_probes",
            "scope": {
                "host": selected["host"],
                "exact_path": selected["path"],
                "query_parameter_names": selected["query_parameter_names"],
                "max_network_operations": 120,
                "max_duration_seconds": 300,
            },
            "status": "queued",
        }
        audit_entries.append(audit_entry)
        source_scan.results = json.dumps(source_results, ensure_ascii=False)
        db.session.add(child_scan)
        db.session.commit()

        try:
            enqueue_scan(scan_id, target_url, str(current_user.id), options)
        except ScanQueueError:
            child_scan.status = "error"
            audit_entry["status"] = "queue_failed"
            audit_entry["completed_at"] = datetime.now(timezone.utc).isoformat()
            source_scan.results = json.dumps(source_results, ensure_ascii=False)
            db.session.commit()
            flash("تم تسجيل الموافقة، لكن تعذر إدراج الاختبار في الطابور. لم تُرسل طلبات إلى الموقع.", "danger")
            return redirect(url_for("main.site_map_route", profile_id=profile_id))

        flash(
            "تم تسجيل الموافقة وإرسال اختبار نشط محدود للمسار المحدد. "
            "راجع صفحة التقدم لمتابعة الطلبات والنتائج.",
            "success",
        )
        return redirect(url_for("main.scan_progress_route", scan_id=scan_id))

    except ValueError as exc:
        db.session.rollback()
        flash(f"تعذر إعداد الاختبار النشط: {exc}", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))
    except Exception as exc:
        db.session.rollback()
        current_app.logger.exception("Critical-route active test creation failed for profile %s: %s", profile_id, exc)
        flash("حدث خطأ أثناء تجهيز الاختبار النشط. لم يتم تأكيد بدء الاختبار.", "danger")
        return redirect(url_for("main.site_map_route", profile_id=profile_id))


@main_bp.route('/ai-recon', methods=['POST'])
@login_required
@limiter.limit("10 per hour")
def ai_recon_route():
    # AI reconnaissance performs real network requests too; it must use the
    # same explicit server-side authorization gate and bounded budgets as scans.
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required."}), 400

    target_url = data.get('target_url')
    if not isinstance(target_url, str) or not target_url.strip():
        return jsonify({"error": "Target URL is required."}), 400
    target_url = target_url.strip()

    try:
        options = validate_scan_options({
            "target_url": target_url,
            "authorization_confirmed": data.get("authorization_confirmed"),
            "thread_count": 5,
            "max_depth": 1,
            "timeout": 10,
            "max_network_operations": 30,
            "max_duration_seconds": 60,
            "max_cpu_seconds": 30,
            "max_memory_mb": 256,
            "site_intelligence_enabled": False,
        })
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    temp_scan_id = f"ai-recon-{uuid.uuid4().hex[:8]}"
    app_instance = current_app._get_current_object()

    scanner = None
    try:
        scanner = EthicalSecurityScannerV7(app_instance, target_url, temp_scan_id, options)
        recon_module = AIReconModule(scanner.context)
        return jsonify(recon_module.run())
    except Exception as exc:
        logger.error("AI Recon failed (%s).", type(exc).__name__, exc_info=True)
        return jsonify({"error": "Failed to perform AI reconnaissance"}), 500
    finally:
        if scanner is not None:
            try:
                scanner.shutdown_selenium_driver()
            except Exception:
                logger.warning("AI Recon browser cleanup failed.", exc_info=True)


@main_bp.route('/scan_progress/<scan_id>')
@login_required
def scan_progress_route(scan_id):
    scan = db.session.execute(db.select(Scan).filter_by(id=scan_id, user_id=current_user.id)).scalar_one_or_none()
    if not scan: abort(404)

    # Reconcile a finished RQ job before rendering the progress page. This
    # also recovers older pages that were opened while their status cache was stale.
    reconcile_scan_state(scan)
    db.session.refresh(scan)

    if scan.status in ['completed', 'partial', 'error', 'aborted']:
        return redirect(url_for('main.results_route', scan_id=scan_id))

    initial_status = scan.status
    initial_phase = "تهيئة المحرك"
    if initial_status == "queued" and get_scan_job_status(scan_id) == "started":
        initial_status = "running"
        initial_phase = "تهيئة عامل التنفيذ"

    return render_template(
        'scan_progress.html',
        scan_id=scan_id,
        target_url=scan.target_url,
        initial_status=initial_status,
        initial_phase=initial_phase,
    )




# ========================= PDF Report Download =========================
@main_bp.route('/download_report/<scan_id>/<lang>')
@login_required
def download_report_route(scan_id, lang='en'):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    # A PDF is another view of the same persisted assessment, so it must use
    # the same reconciled terminal state and completeness warnings as HTML.
    reconcile_scan_state(scan)
    db.session.refresh(scan)
    redis_status = ""
    try:
        if redis_client is not None:
            redis_status = redis_client.hget(f"scan:{scan_id}", "status") or ""
    except Exception:
        logger.debug("Unable to read cached status for PDF report %s.", scan_id, exc_info=True)
    status = _resolve_scan_status(scan.status, redis_status)
    if status not in {"completed", "partial", "error", "aborted"}:
        flash("التقرير غير جاهز بعد.", "warning")
        return redirect(url_for("main.scan_progress_route", scan_id=scan_id))

    lang = lang if lang in {"ar", "en"} else "en"
    report_warning = None
    try:
        results = json.loads(scan.results or "{}")
        if not isinstance(results, dict):
            raise ValueError("Persisted report is not a JSON object.")
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        logger.error("PDF report data parse failed for scan %s: %s", scan_id, exc)
        results = {}
        report_warning = (
            "تعذر تحميل التقرير المحفوظ بالكامل؛ البيانات المعروضة قد تكون غير مكتملة."
            if lang == "ar" else
            "The persisted report could not be fully loaded; the exported data may be incomplete."
        )

    if not results:
        results = {
            "scan_id": scan.id,
            "target": scan.target_url,
            "scan_time": scan.created_at.isoformat() if scan.created_at else datetime.now(timezone.utc).isoformat(),
            "risk_score": 0,
            "vulnerabilities": [],
            "scan_stats": {},
        }
    results["scan_id"] = results.get("scan_id") or scan.id
    results["target"] = results.get("target") or scan.target_url
    vulnerabilities = results.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        vulnerabilities = []
        report_warning = report_warning or (
            "قائمة النتائج الفنية غير صالحة؛ قد يكون التقرير جزئيًا."
            if lang == "ar" else
            "The technical findings list is invalid; this report may be partial."
        )
    results["vulnerabilities"] = [item for item in vulnerabilities if isinstance(item, dict)]
    scan_stats = results.get("scan_stats")
    if not isinstance(scan_stats, dict):
        scan_stats = {}
    scan_stats["status"] = status
    results["scan_stats"] = scan_stats

    if status == "error":
        report_warning = report_warning or (
            "توقف الفحص بسبب خطأ؛ النتائج المتاحة جزئية ولا تمثل تغطية كاملة."
            if lang == "ar" else
            "The scan ended with an error; available findings are partial and do not represent full coverage."
        )
    elif status == "aborted":
        report_warning = report_warning or (
            "أُوقف الفحص قبل اكتماله؛ النتائج المتاحة جزئية."
            if lang == "ar" else
            "The scan was aborted before completion; available findings are partial."
        )
    elif status == "partial":
        report_warning = report_warning or (
            "اكتمل الفحص بحالة جزئية؛ راجع فجوات التغطية والمحركات التي لم تُنفّذ."
            if lang == "ar" else
            "The scan ended partially; review coverage gaps and modules that did not run."
        )
    elif not results["vulnerabilities"]:
        report_warning = report_warning or (
            "لم تُرصد ثغرات ضمن نطاق واختبارات هذه الجلسة؛ هذا لا يثبت خلو التطبيق بالكامل."
            if lang == "ar" else
            "No vulnerabilities were observed within this session's scope and tests; this does not prove the application is vulnerability-free."
        )

    context = _prepare_report_context(results, lang)
    context["scan_status"] = status
    context["report_warning"] = report_warning
    rendered_html = render_template('report_template.html', **context)

    try:
        pdf = _render_report_pdf_with_chromium(rendered_html)
        response = make_response(pdf)
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename=Security_Report_{scan_id}.pdf'
        response.headers['Content-Length'] = str(len(pdf))
        return response

    except Exception as e:
        logger.error("PDF Generation Error for scan %s: %s", scan_id, e, exc_info=True)
        flash("تعذر إنشاء PDF باستخدام Chromium. تحقق من تثبيت المتصفح وسجلات الخادم.", "danger")
        return redirect(url_for('main.results_route', scan_id=scan_id, lang=lang))



# ========================= Safe Structured Report Exports =========================
# Export projections are deliberately allow-listed. Raw request/response bodies,
# probe values, cookies, tokens, and arbitrary nested evidence are never exported.
_EXPORT_FINDING_FIELDS = (
    "name", "severity", "cwe", "cvss_score", "cvss", "confidence",
    "description", "remediation", "detected_at", "status",
)
_EXPORT_EVIDENCE_FIELDS = (
    "method", "parameter", "parameter_name", "input_location",
    "status_code", "response_status", "response_time_ms", "response_hash",
    "baseline_status", "probe_status", "baseline_length", "probe_length",
    "reflected", "evidence_type", "verification_state", "matched_rule", "url",
)
_EXPORT_STATS_FIELDS = (
    "status", "duration", "elapsed_seconds", "total_requests",
    "requests_made", "requests_blocked", "network_operations",
    "max_network_operations", "urls_discovered", "urls_crawled",
    "modules_selected", "modules_started", "modules_completed",
    "modules_failed", "modules_skipped", "coverage_percent",
    "resource_budget_exhausted", "terminal_outcome", "module_failure_count",
    "critical_route_policy_blocks", "stateful_route_policy_blocks",
    "stateful_operation_parameter_blocks", "safe_policy_blocks",
)


def _safe_export_origin(value):
    """Return scheme + host + port only; never export URL credentials, paths, or queries."""
    try:
        parsed = urlsplit(str(value or "").strip())
        hostname = parsed.hostname
        if not parsed.scheme or not hostname:
            return None
        host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
        try:
            port = parsed.port
        except ValueError:
            return None
        netloc = f"{host}:{port}" if port else host
        return f"{parsed.scheme.lower()}://{netloc}"
    except (TypeError, ValueError):
        return None


def _safe_export_scalar(value, max_length=2000):
    """Keep only bounded JSON scalars; reject arbitrary nested or unserializable values."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else None
    if isinstance(value, str):
        text_value = value.replace("\x00", "")[:max_length]
        text_value = re.sub(
            r"https?://[^\s<>\"']+",
            lambda match: _safe_export_origin(match.group(0)) or "[URL REDACTED]",
            text_value,
            flags=re.IGNORECASE,
        )
        text_value = re.sub(
            r"(\b(?:password|passwd|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|authorization|cookie|session(?:[_-]?id)?)\b\s*[:=]\s*)[^\s,;]+",
            r"\1[REDACTED]",
            text_value,
            flags=re.IGNORECASE,
        )
        text_value = re.sub(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[JWT REDACTED]",
            text_value,
        )
        return text_value
    return None


def _safe_export_identifier_list(value, limit=20):
    """Keep only bounded identifier-like values; exclude arbitrary paths and payloads."""
    if not isinstance(value, (list, tuple, set)):
        return []
    return sorted({
        item.strip()[:128]
        for item in value
        if isinstance(item, str)
        and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", item.strip())
    })[:limit]


def _safe_export_module_names(values, limit=300):
    """Normalize strings or module metadata records into a safe identifier list."""
    if not isinstance(values, (list, tuple, set)):
        return []
    names = set()
    for item in values:
        name = item if isinstance(item, str) else item.get("name") if isinstance(item, dict) else None
        if isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name.strip()):
            names.add(name.strip())
    return sorted(names)[:limit]


def _safe_export_finding(finding):
    if not isinstance(finding, dict):
        return {}
    exported = {}
    for key in _EXPORT_FINDING_FIELDS:
        if key in finding:
            value = _safe_export_scalar(finding.get(key))
            if value is not None:
                exported[key] = value

    sources = finding.get("source_modules", [])
    if not isinstance(sources, (list, tuple, set)):
        sources = []
    if finding.get("source_module"):
        sources = list(sources) + [finding.get("source_module")]
    safe_sources = _safe_export_identifier_list(sources, limit=12)
    if safe_sources:
        exported["source_modules"] = safe_sources

    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        safe_evidence = {}
        for key in _EXPORT_EVIDENCE_FIELDS:
            if key not in evidence:
                continue
            value = evidence.get(key)
            if key == "url":
                value = _safe_export_origin(value)
            else:
                value = _safe_export_scalar(value, max_length=500)
            if value is not None:
                safe_evidence[key] = value
        if safe_evidence:
            exported["evidence"] = safe_evidence

    correlation = finding.get("correlation")
    if isinstance(correlation, dict):
        safe_correlation = {}
        if isinstance(correlation.get("status"), str) and correlation.get("status") in {"linked", "unmapped"}:
            safe_correlation["status"] = correlation["status"]
        endpoint_type = correlation.get("endpoint_type")
        if isinstance(endpoint_type, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", endpoint_type):
            safe_correlation["endpoint_type"] = endpoint_type
        for field in ("relationship_types", "related_input_field_keys"):
            values = _safe_export_identifier_list(correlation.get(field), limit=20)
            if values:
                safe_correlation[field] = values
        fingerprint = correlation.get("application_graph_fingerprint")
        if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-fA-F]{16,64}", fingerprint):
            safe_correlation["application_graph_fingerprint"] = fingerprint.lower()
        # Endpoint locators and asset keys are intentionally omitted: they can
        # expose private route names, identifiers, or application topology.
        if safe_correlation:
            exported["correlation"] = safe_correlation

    verification = finding.get("verification")
    if isinstance(verification, dict):
        allowed_statuses = {
            "candidate", "verified", "rejected", "inconclusive", "not_tested",
            "evidence_supported", "manual_review_required", "invalid_record",
        }
        allowed_modes = {
            "offline_evidence_integrity",
            "active_retest",
            "active_read_only_retest_with_evidence_integrity",
            "active_read_only_retest",
            "active_read_only_retest_reused",
            "candidate_requires_strategy",
            "policy_preflight",
            "candidate_and_policy_assessment_with_evidence_integrity",
        }
        safe_verification = {}
        status = verification.get("verification_status")
        if isinstance(status, str) and status in allowed_statuses:
            safe_verification["verification_status"] = status
        integrity_status = verification.get("evidence_integrity_status")
        if isinstance(integrity_status, str) and integrity_status in {
            "evidence_supported", "manual_review_required", "invalid_record"
        }:
            safe_verification["evidence_integrity_status"] = integrity_status
        mode = verification.get("verification_mode")
        if isinstance(mode, str) and mode in allowed_modes:
            safe_verification["verification_mode"] = mode
        active_verification = verification.get("active_verification_performed", False)
        verification_reused = verification.get("verification_reused", False)
        safe_verification["active_verification_performed"] = (
            active_verification if isinstance(active_verification, bool) else False
        )
        safe_verification["verification_reused"] = (
            verification_reused if isinstance(verification_reused, bool) else False
        )
        for field in (
            "original_request_reference", "reused_from_finding_id",
            "reason_code", "verified_at", "verification_completed_at",
        ):
            value = verification.get(field)
            if not isinstance(value, str) or not value:
                continue
            if field == "original_request_reference" and not re.fullmatch(r"REQ-[0-9a-fA-F]{24}", value):
                continue
            if field == "reused_from_finding_id" and not re.fullmatch(r"FND-[0-9a-fA-F]{24}", value):
                continue
            if field == "reason_code" and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", value):
                continue
            safe_verification[field] = value[:64]
        reason = verification.get("reason")
        if isinstance(reason, str):
            safe_verification["reason"] = redact_sensitive_text(reason, max_length=240)

        for field in ("evidence_level", "evidence_strength"):
            value = verification.get(field)
            if isinstance(value, str):
                safe_verification[field] = value[:48]
        for field in (
            "observation_count", "source_engine_count",
            "independent_observation_count", "independent_engine_proof_count",
        ):
            try:
                safe_verification[field] = max(0, min(1000, int(verification.get(field, 0))))
            except (TypeError, ValueError, OverflowError):
                pass
        missing = _safe_export_identifier_list(verification.get("missing_signals"), limit=12)
        if missing:
            safe_verification["missing_signals"] = missing
        if "cross_engine_corroborated" in verification:
            corroborated = verification.get("cross_engine_corroborated")
            safe_verification["cross_engine_corroborated"] = (
                corroborated if isinstance(corroborated, bool) else False
            )
        else:
            safe_verification["cross_engine_corroborated"] = len(safe_sources) >= 2

        comparison = verification.get("comparison")
        if isinstance(comparison, dict):
            safe_comparison = {}
            for key in (
                "baseline_to_true_similarity", "baseline_to_false_similarity",
                "true_to_false_similarity", "true_branch_repeatability",
                "false_branch_repeatability",
            ):
                value = comparison.get(key)
                if isinstance(value, (int, float)) and 0 <= value <= 1:
                    safe_comparison[key] = round(float(value), 4)
            if safe_comparison:
                safe_verification["comparison"] = safe_comparison

        fingerprints = verification.get("response_fingerprints")
        if isinstance(fingerprints, dict):
            safe_fingerprints = {
                key: value.lower()
                for key, value in fingerprints.items()
                if key in {"baseline", "true", "false", "repeat_true", "repeat_false"}
                and isinstance(value, str)
                and re.fullmatch(r"[0-9a-fA-F]{64}", value)
            }
            if safe_fingerprints:
                safe_verification["response_fingerprints"] = safe_fingerprints

        attempts = verification.get("attempts")
        if isinstance(attempts, list):
            safe_attempts = []
            for attempt in attempts[:5]:
                if not isinstance(attempt, dict):
                    continue
                item = {}
                for field in ("probe_kind", "request_status", "recorded_at"):
                    value = attempt.get(field)
                    if isinstance(value, str):
                        item[field] = _safe_export_scalar(value, max_length=64)
                request_ref = attempt.get("request_reference")
                if isinstance(request_ref, str) and re.fullmatch(r"VRQ-[0-9a-fA-F]{24}", request_ref):
                    item["request_reference"] = request_ref
                value_hash = attempt.get("value_sha256")
                if isinstance(value_hash, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value_hash):
                    item["value_sha256"] = value_hash.lower()
                try:
                    response_status = int(attempt.get("response_status"))
                    if 100 <= response_status <= 599:
                        item["response_status"] = response_status
                except (TypeError, ValueError, OverflowError):
                    pass
                response_reference = attempt.get("response_reference")
                if isinstance(response_reference, dict):
                    response_id = response_reference.get("id")
                    fingerprint = response_reference.get("fingerprint")
                    if (
                        isinstance(response_id, str)
                        and re.fullmatch(r"RSP-[0-9a-fA-F]{24}", response_id)
                        and isinstance(fingerprint, str)
                        and re.fullmatch(r"[0-9a-fA-F]{64}", fingerprint)
                    ):
                        item["response_reference"] = {
                            "id": response_id,
                            "fingerprint": fingerprint.lower(),
                        }
                if item:
                    safe_attempts.append(item)
            if safe_attempts:
                safe_verification["attempts"] = safe_attempts

        if verification.get("confidence_cap") is not None:
            cap = _safe_export_scalar(verification.get("confidence_cap"))
            if isinstance(cap, (int, float)) and 0 <= cap <= 1:
                safe_verification["confidence_cap"] = cap
        exported["verification"] = safe_verification

    # [الامتثال] تصنيف النتيجة وفق OWASP Top 10 (2021) وفصول WSTG.
    # التصنيف مشتق من الاسم وCWE فقط — وكلاهما مصدَّر أصلاً ضمن القائمة
    # البيضاء — فلا يضيف أي كشف جديد للبيانات الحساسة.
    classification = classify_finding(finding)
    safe_compliance = {}
    owasp = classification.get("owasp_2021")
    if isinstance(owasp, dict) and owasp.get("id"):
        safe_compliance["owasp_2021"] = {
            "code": owasp.get("code"),
            "id": owasp.get("id"),
            "title_en": owasp.get("title_en"),
            "title_ar": owasp.get("title_ar"),
        }
    wstg_ids = [
        str(chapter.get("id"))
        for chapter in (classification.get("wstg") or [])
        if isinstance(chapter, dict) and chapter.get("id")
    ]
    if wstg_ids:
        safe_compliance["wstg"] = wstg_ids
    if classification.get("mapped_by") and classification["mapped_by"] != "none":
        safe_compliance["mapped_by"] = classification["mapped_by"]
    if safe_compliance:
        exported["compliance"] = safe_compliance
    return exported


def _safe_export_pipeline(pipeline):
    if not isinstance(pipeline, dict):
        return None
    stage_names = ("discovery", "application_graph", "detection", "correlation", "verification")
    allowed_statuses = {"pending", "running", "completed", "partial", "failed", "skipped", "cancelled"}
    safe = {
        "version": 1,
        "status": pipeline.get("status") if isinstance(pipeline.get("status"), str) and pipeline.get("status") in allowed_statuses else "unknown",
        "terminal_outcome": pipeline.get("terminal_outcome") if pipeline.get("terminal_outcome") in {"completed", "partial", "failed", "cancelled"} else "unknown",
        "termination_reason_code": (
            pipeline.get("termination_reason_code")
            if isinstance(pipeline.get("termination_reason_code"), str)
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", pipeline.get("termination_reason_code"))
            else None
        ),
        "flow": [name for name in pipeline.get("flow", []) if name in stage_names]
        if isinstance(pipeline.get("flow", []), list) else list(stage_names),
        "stages": {},
    }
    summary_fields = {
        "scheduled", "completed", "partial", "failed", "skipped", "unstarted",
        "nodes", "edges", "omitted_nodes", "omitted_edges",
        "findings_considered", "findings_deferred_by_limit",
        "linked_to_application_assets", "unmapped_findings",
        "corroborated_by_multiple_engines", "evidence_supported",
        "manual_review_required", "invalid_record", "cross_engine_corroborated",
        "candidate", "verified", "rejected", "inconclusive", "not_tested",
        "verification_reused_count", "requests_sent", "requests_blocked",
        "active_verification_performed", "verification_mode", "graph_fingerprint",
        "reason_code", "reason", "prerequisites",
    }
    stages = pipeline.get("stages", {})
    if isinstance(stages, dict):
        for name in stage_names:
            record = stages.get(name)
            if not isinstance(record, dict):
                continue
            status = record.get("status")
            if not isinstance(status, str) or status not in allowed_statuses:
                status = "unknown"
            stage = {"status": status}
            for field in ("started_at", "completed_at"):
                stamp = record.get(field)
                if isinstance(stamp, str):
                    stage[field] = stamp[:48]
            summary = record.get("summary", {})
            if isinstance(summary, dict):
                safe_summary = {}
                for key in summary_fields:
                    value = summary.get(key)
                    if isinstance(value, (bool, int, float)):
                        safe_summary[key] = value
                    elif isinstance(value, str) and key in {"verification_mode", "graph_fingerprint"}:
                        safe_summary[key] = value[:96]
                    elif isinstance(value, str) and key == "reason_code" and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", value):
                        safe_summary[key] = value
                    elif isinstance(value, str) and key == "reason":
                        safe_summary[key] = redact_sensitive_text(value, max_length=200)
                    elif key == "prerequisites" and isinstance(value, dict):
                        safe_summary[key] = {
                            stage_name: stage_status
                            for stage_name, stage_status in value.items()
                            if stage_name in stage_names and stage_status in allowed_statuses
                        }
                stage["summary"] = safe_summary
            safe["stages"][name] = stage
    claims = pipeline.get("claims", {})
    if isinstance(claims, dict):
        safe["claims"] = {
            key: (
                claims.get(key)
                if isinstance(claims.get(key), bool)
                else False
            )
            for key in ("active_verification_performed", "evidence_integrity_validation_performed")
        }
    return safe


def _safe_export_coverage(coverage):
    if not isinstance(coverage, dict):
        return None
    safe = {"version": 1}
    for field in (
        "module_execution_completeness",
        "surface_coverage_completeness",
        "overall_coverage_completeness",
        "execution_completeness",
    ):
        value = coverage.get(field)
        if isinstance(value, str) and value in {"complete", "partial", "unknown"}:
            safe[field] = value
    for field in (
        "selected_modules", "scheduled_modules", "auto_enabled_modules",
        "passive_observers", "executed_modules", "skipped_modules", "unstarted_modules",
    ):
        values = _safe_export_module_names(coverage.get(field), limit=300)
        if values:
            safe[field] = values
    protocols = _safe_export_identifier_list(coverage.get("detected_protocols"), limit=200)
    if protocols:
        safe["detected_protocols"] = protocols
    registry = coverage.get("module_registry")
    if isinstance(registry, dict):
        try:
            registered_count = max(0, min(1000, int(registry.get("registered_count", 0) or 0)))
        except (TypeError, ValueError, OverflowError):
            registered_count = 0
        registry_healthy = registry.get("healthy", False)
        safe_registry = {
            "registered_count": registered_count,
            "healthy": registry_healthy if isinstance(registry_healthy, bool) else False,
            "registered_modules": _safe_export_module_names(
                registry.get("registered_modules"), limit=400
            ),
        }
        failures = []
        raw_failures = registry.get("import_failures", [])
        if isinstance(raw_failures, list):
            for item in raw_failures[:200]:
                if not isinstance(item, dict):
                    continue
                name = item.get("module")
                if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name):
                    continue
                failure = {"module": name}
                for field in ("reason", "error_type"):
                    value = item.get(field)
                    if isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", value):
                        failure[field] = value
                failures.append(failure)
        if failures:
            safe_registry["import_failures"] = failures
        safe["module_registry"] = safe_registry
    states = coverage.get("module_states", {})
    if isinstance(states, dict):
        safe_states = {}
        for name, state in states.items():
            if (
                isinstance(name, str)
                and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", name)
                and isinstance(state, str) and state in {
                    "queued", "running", "completed", "partial", "cached",
                    "skipped", "failed", "timed_out", "cancelled", "unstarted",
                }
            ):
                safe_states[name] = state
        if safe_states:
            safe["module_states"] = safe_states

    lifecycle = coverage.get("module_execution_records", {})
    if isinstance(lifecycle, dict):
        safe_lifecycle = {}
        for name, record in list(lifecycle.items())[:300]:
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name)
                or not isinstance(record, dict)
            ):
                continue
            state = record.get("status")
            if not isinstance(state, str) or state not in {
                "queued", "running", "completed", "partial", "cached",
                "failed", "skipped", "timed_out", "cancelled",
            }:
                continue
            item = {"status": state}
            for field in ("queued_at", "started_at", "finished_at"):
                stamp = record.get(field)
                if isinstance(stamp, str):
                    item[field] = stamp[:48]
            duration = record.get("duration_seconds")
            if isinstance(duration, (int, float)) and not isinstance(duration, bool) and 0 <= duration <= 86400:
                item["duration_seconds"] = round(float(duration), 3)
            reason_code = record.get("reason_code")
            if isinstance(reason_code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", reason_code):
                item["reason_code"] = reason_code
            # Free-form execution reasons remain in the encrypted report; do
            # not expose them in a portable export because they may contain paths.
            safe_lifecycle[name] = item
        if safe_lifecycle:
            safe["module_execution_records"] = safe_lifecycle

    raw_counts = coverage.get("counts", {})
    count_fields = {
        "scheduled", "completed", "partial", "cached", "skipped", "failed",
        "timed_out", "unstarted", "protocol_coverage_gaps", "surface_route_gaps",
    }
    if isinstance(raw_counts, dict):
        counts = {}
        for key in count_fields:
            value = raw_counts.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                counts[key] = value
        if counts:
            safe["counts"] = counts
    gaps = coverage.get("coverage_gaps", [])
    if isinstance(gaps, list):
        safe_gaps = []
        for gap in gaps[:200]:
            if not isinstance(gap, dict):
                continue
            entry = {}
            for field in ("category", "reason", "reason_code"):
                value = gap.get(field)
                if isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", value):
                    entry[field] = value
            # Free-form module details may contain private endpoint paths or
            # filesystem locations. Keep only stable reason codes in exports.
            name = gap.get("name")
            if isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,95}", name):
                entry["name"] = name
            missing = _safe_export_identifier_list(gap.get("missing_modules"), limit=30)
            if missing:
                entry["missing_modules"] = missing
            if entry:
                safe_gaps.append(entry)
        if safe_gaps:
            safe["coverage_gaps"] = safe_gaps
    return safe


def _safe_export_engine_summary(value, allowed_fields):
    """Export numeric/boolean engine summaries only; exclude endpoints, method names and request data."""
    if not isinstance(value, dict):
        return {}
    safe = {}
    for field in allowed_fields:
        item = value.get(field)
        if isinstance(item, bool):
            safe[field] = item
        elif isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 10**9:
            safe[field] = item
        elif isinstance(item, float) and item == item and 0 <= item <= 10**9:
            safe[field] = round(item, 4)
    return safe


_API_SECURITY_EXPORT_FIELDS = (
    "operations_discovered", "operations_eligible", "operations_tested",
    "operations_skipped", "requests_sent", "requests_blocked",
    "request_contract_probes", "response_contracts_checked",
    "contract_mismatches", "authentication_contract_candidates",
    "authentication_checks_skipped_no_authenticated_session",
    "mass_assignment_review_candidates",
    "bola_fixtures_configured", "bola_fixtures_tested", "bola_verified",
    "bola_rejected", "bola_not_tested",
    "bopla_fixtures_tested", "bopla_verified", "bopla_rejected",
    "bopla_not_tested", "state_changing_requests_sent",
)
_PROTOCOL_SECURITY_EXPORT_FIELDS = (
    "rpc_endpoints_observed", "rpc_methods_observed",
    "read_only_methods_allowlisted", "active_authorization_enabled",
    "authenticated_session_configured", "active_methods_tested",
    "anonymous_success_candidates", "protected_methods_observed",
    "methods_not_tested", "requests_sent", "requests_blocked",
    "websocket_frames_observed", "websocket_payload_values_persisted",
    "grpc_active_methods_tested", "state_changing_requests_sent",
)
_WEBSOCKET_EXPORT_FIELDS = (
    "frames_observed", "frames_metadata_retained",
    "maximum_frames_retained", "maximum_frame_bytes_for_protocol_inspection",
    "payload_values_persisted", "frame_capture_complete",
)
_BROWSER_WORKFLOW_EXPORT_FIELDS = (
    "websocket_handshakes_observed", "websocket_frames_observed",
    "websocket_frame_metadata_retained", "websocket_frames_sent",
    "websocket_frames_received", "websocket_frame_payloads_persisted",
    "websocket_frame_capture_complete",
)


def _safe_export_route_locator(value):
    """Keep an inventoried route shape while redacting identifiers and secret segments."""
    try:
        parsed = urlsplit(str(value or "").strip())
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        origin = _safe_export_origin(f"{parsed.scheme}://{parsed.netloc}")
        if not origin:
            return None
        raw_segments = (parsed.path or "/").split("/")
        safe_segments = []
        redact_next = False
        for raw_segment in raw_segments:
            segment = unquote(raw_segment or "")
            lowered = segment.casefold()
            if redact_next:
                safe_segments.append("{redacted}")
                redact_next = False
            elif re.search(
                r"(?i)(password|passwd|secret|token|session|cookie|authorization|credential|api[_-]?key|private[_-]?key|signature|csrf|xsrf|otp|totp|email|phone|address|ssn|dob)",
                lowered,
            ):
                safe_segments.append("{sensitive}")
                redact_next = True
            elif re.fullmatch(
                r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                segment,
            ):
                safe_segments.append("{uuid}")
            elif re.fullmatch(r"(?i)[0-9a-f]{32,}", segment) or len(segment) > 80:
                safe_segments.append("{redacted}")
            elif re.fullmatch(r"\d{7,}", segment):
                safe_segments.append("{id}")
            else:
                safe_segments.append(segment[:120])
        safe_path = "/".join(safe_segments) or "/"
        return f"{origin}{safe_path}"[:1200]
    except (TypeError, ValueError, UnicodeError):
        return None


def _safe_export_critical_route_batch(batch, entries):
    """Export an auditable batch ledger without account IDs, secrets, or raw inputs."""
    if not isinstance(batch, dict):
        return None

    allowed_statuses = {
        "not_authorized", "awaiting_discovery", "discovering", "queued",
        "running", "completed", "partial", "failed", "skipped",
        "no_eligible_routes",
    }
    safe = {}
    for field in (
        "version", "requested", "authorized", "authorized_at",
        "acknowledgement_version", "execution_profile", "status",
        "reason_code", "reason", "routes_discovered", "routes_eligible",
        "routes_selected", "max_routes", "max_network_operations_per_route",
        "created_at", "updated_at",
    ):
        value = batch.get(field)
        if isinstance(value, bool):
            safe[field] = value
        elif isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100000:
            safe[field] = value
        elif isinstance(value, str):
            if field == "status":
                safe[field] = value if value in allowed_statuses else "unknown"
            elif field == "reason_code":
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", value):
                    safe[field] = value
            elif field == "execution_profile":
                if re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", value):
                    safe[field] = value
            elif field in {"authorized_at", "created_at", "updated_at"}:
                safe[field] = value[:48]
            elif field == "acknowledgement_version":
                safe[field] = value[:48]
            elif field == "reason":
                safe[field] = _safe_export_scalar(value, max_length=240)

    allowed_methods = batch.get("allowed_http_methods", [])
    if isinstance(allowed_methods, list):
        safe["allowed_http_methods"] = [
            item[:100] for item in allowed_methods[:8]
            if isinstance(item, str)
            and (
                item in {"GET", "HEAD", "OPTIONS", "POST"}
                or item == "POST only with explicit read-only API/form contract evidence"
            )
        ]

    counts = batch.get("counts")
    if isinstance(counts, dict):
        safe_counts = {}
        for key in (
            "routes_discovered", "routes_eligible", "routes_enqueued",
            "routes_completed", "routes_failed", "routes_skipped", "routes_pending",
        ):
            value = counts.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100000:
                safe_counts[key] = value
        safe["counts"] = safe_counts

    safe_entries = []
    valid_entry_statuses = {
        "queued", "running", "started", "scanning", "completed",
        "partial", "error", "aborted", "skipped", "queue_failed",
    }
    for entry in entries[:200] if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        item = {}
        for field in ("scan_id", "batch_id", "source_scan_id", "route_asset_key"):
            value = entry.get(field)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,180}", value):
                item[field] = value
        locator = _safe_export_route_locator(entry.get("route_locator"))
        if locator:
            item["route_locator"] = locator
        risk = entry.get("route_risk")
        if isinstance(risk, str) and risk in {"critical", "high"}:
            item["route_risk"] = risk
        categories = entry.get("route_risk_categories")
        if isinstance(categories, list):
            allowed_categories = {
                "identity_and_access", "financial_and_payment",
                "sensitive_data", "state_changing_action",
            }
            item["route_risk_categories"] = [
                value for value in categories[:8]
                if isinstance(value, str) and value in allowed_categories
            ]
        entry_status = entry.get("status")
        if isinstance(entry_status, str):
            item["status"] = entry_status if entry_status in valid_entry_statuses else "unknown"
        reason_code = entry.get("reason_code")
        if isinstance(reason_code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", reason_code):
            item["reason_code"] = reason_code
        reason = entry.get("reason")
        if isinstance(reason, str):
            item["reason"] = _safe_export_scalar(reason, max_length=240)

        scope = entry.get("scope")
        if isinstance(scope, dict):
            safe_scope = {}
            host = scope.get("host")
            if isinstance(host, str) and re.fullmatch(r"[A-Za-z0-9.:-]{1,255}", host):
                safe_scope["host"] = host
            exact_path = scope.get("exact_path")
            if isinstance(exact_path, str):
                safe_path_locator = _safe_export_route_locator(
                    f"https://export.invalid{exact_path}"
                )
                if safe_path_locator:
                    safe_scope["exact_path"] = urlsplit(safe_path_locator).path
            methods = scope.get("allowed_methods")
            if isinstance(methods, list):
                safe_scope["allowed_methods"] = [
                    method for method in methods[:8]
                    if isinstance(method, str) and method in {"GET", "HEAD", "OPTIONS", "POST"}
                ]
            if scope.get("post_requires_read_only_contract") is True:
                safe_scope["post_requires_read_only_contract"] = True
            for field in ("max_network_operations", "max_duration_seconds"):
                value = scope.get(field)
                if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100000:
                    safe_scope[field] = value
            if safe_scope:
                item["scope"] = safe_scope

        summary = entry.get("result_summary")
        if isinstance(summary, dict):
            safe_summary = {}
            for field in (
                "scan_status", "finding_count", "requests_made", "requests_blocked",
                "duration", "module_execution_completeness", "overall_coverage_completeness",
            ):
                value = summary.get(field)
                if field == "scan_status" and isinstance(value, str) and value in {"completed", "partial", "error", "aborted"}:
                    safe_summary[field] = value
                elif field in {"finding_count", "requests_made", "requests_blocked"} and isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10000000:
                    safe_summary[field] = value
                elif field in {"duration", "module_execution_completeness", "overall_coverage_completeness"} and isinstance(value, str):
                    safe_summary[field] = value[:80]
            if safe_summary:
                item["result_summary"] = safe_summary

        if item:
            safe_entries.append(item)

    safe["routes"] = safe_entries
    return safe


def _safe_export_waf_assessment(value):
    """Export passive edge evidence only; never export response bodies or request headers wholesale."""
    if not isinstance(value, dict):
        return None
    safe = {}
    string_fields = (
        "status", "reason_code", "edge_provider", "waf_provider",
        "confidence", "response_classification", "origin_visibility",
        "interpretation",
    )
    for field in string_fields:
        item = value.get(field)
        if isinstance(item, str):
            safe[field] = _safe_export_scalar(item, max_length=400)
    for field in (
        "http_status", "requests_used_for_fingerprint",
    ):
        item = value.get(field)
        if isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 100000:
            safe[field] = item
    for field in (
        "challenge_observed", "cloudflare_challenge_observed",
        "edge_block_observed", "active_bypass_attempted", "attack_payloads_sent",
    ):
        item = value.get(field)
        if isinstance(item, bool):
            safe[field] = item
    for field in ("edge_provider", "waf_provider"):
        if safe.get(field) and safe[field] not in {
            "Cloudflare", "Sucuri", "Imperva", "Reblaze", "AWS WAF",
            "ModSecurity", "Akamai", "AWS CloudFront", "Unidentified protection layer",
        }:
            safe[field] = "Unidentified protection layer"
    candidates = value.get("provider_candidates")
    if isinstance(candidates, list):
        allowed = {
            "Cloudflare", "Sucuri", "Imperva", "Reblaze", "AWS WAF",
            "ModSecurity", "Akamai", "AWS CloudFront",
        }
        safe["provider_candidates"] = [
            item for item in candidates[:8]
            if isinstance(item, str) and item in allowed
        ]
    signals = value.get("signals")
    if isinstance(signals, list):
        safe["signals"] = [
            _safe_export_scalar(item, max_length=80)
            for item in signals[:24] if isinstance(item, str)
        ]
    origin_hints = value.get("origin_hints")
    if isinstance(origin_hints, dict):
        safe["origin_hints"] = {
            key: _safe_export_scalar(origin_hints.get(key), max_length=160)
            for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
            if isinstance(origin_hints.get(key), str)
        }
    return safe


def _build_safe_export_bundle(scan, results, status, warning=None):
    results = results if isinstance(results, dict) else {}
    raw_findings = results.get("vulnerabilities")
    if not isinstance(raw_findings, list):
        raw_findings = []

    raw_stats = results.get("scan_stats")
    if not isinstance(raw_stats, dict):
        raw_stats = {}
    safe_stats = {}
    for key in _EXPORT_STATS_FIELDS:
        if key in raw_stats:
            value = _safe_export_scalar(raw_stats.get(key), max_length=200)
            if value is not None:
                safe_stats[key] = value
    safe_stats["status"] = status
    block_reasons = raw_stats.get("safe_policy_block_reasons", {})
    if isinstance(block_reasons, dict):
        safe_stats["safe_policy_block_reasons"] = {
            key: max(0, min(int(value), 10000000))
            for key, value in block_reasons.items()
            if isinstance(key, str)
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", key)
            and isinstance(value, int) and not isinstance(value, bool)
        }
    termination = raw_stats.get("termination", {})
    if isinstance(termination, dict):
        safe_termination = {}
        reason_code = termination.get("reason_code")
        if isinstance(reason_code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}", reason_code):
            safe_termination["reason_code"] = reason_code
        # Export a stable reason code, not free-form exception text or target paths.
        recorded_at = termination.get("recorded_at")
        if isinstance(recorded_at, str):
            safe_termination["recorded_at"] = recorded_at[:48]
        if safe_termination:
            safe_stats["termination"] = safe_termination

    created_at = getattr(scan, "created_at", None)
    if hasattr(created_at, "isoformat"):
        created_at = created_at.isoformat()
    else:
        created_at = _safe_export_scalar(created_at, max_length=100)

    risk_score = _safe_export_scalar(results.get("risk_score"), max_length=100)
    safe_findings = [
        _safe_export_finding(item)
        for item in raw_findings
        if isinstance(item, dict)
    ]
    compliance_summary = build_compliance_summary(raw_findings)

    bundle = {
        "schema_version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "scan_id": str(getattr(scan, "id", "")),
            "target_origin": _safe_export_origin(getattr(scan, "target_url", "")),
            "created_at": created_at,
            "status": status,
            "risk_score": risk_score,
        },
        "scan_stats": safe_stats,
        "pipeline": _safe_export_pipeline(results.get("pipeline")),
        "scan_coverage": _safe_export_coverage(results.get("scan_coverage")),
        "api_security": _safe_export_engine_summary(
            results.get("api_security_summary"), _API_SECURITY_EXPORT_FIELDS
        ),
        "protocol_security": _safe_export_engine_summary(
            results.get("protocol_security_summary"), _PROTOCOL_SECURITY_EXPORT_FIELDS
        ),
        "websocket_frame_capture": _safe_export_engine_summary(
            results.get("websocket_frame_capture_summary"), _WEBSOCKET_EXPORT_FIELDS
        ),
        "browser_workflow": _safe_export_engine_summary(
            results.get("browser_workflow_summary"), _BROWSER_WORKFLOW_EXPORT_FIELDS
        ),
        "findings": safe_findings,
        "compliance": compliance_summary,
        "export_safety": {
            "raw_request_and_response_bodies_included": False,
            "probe_values_included": False,
            "credentials_and_query_strings_included": False,
            "note": "Sensitive request/response content, cookies, tokens, probe values, URL paths, and query strings are intentionally excluded.",
        },
    }
    critical_batch = _safe_export_critical_route_batch(
        results.get("critical_route_batch"),
        results.get("critical_route_active_tests", []),
    )
    if critical_batch is not None:
        bundle["critical_route_batch"] = critical_batch

    result_context = results.get("context", {})
    if isinstance(result_context, dict):
        waf_summary = _safe_export_waf_assessment(result_context.get("waf_assessment"))
        if waf_summary is not None:
            bundle["waf_assessment"] = waf_summary

    if warning:
        bundle["report_warning"] = _safe_export_scalar(warning, max_length=1000)
    return bundle


def _csv_safe_cell(value):
    """Prevent spreadsheet formula injection in text cells."""
    if value is None:
        return ""
    text_value = str(value).replace("\x00", "")
    if text_value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text_value
    return text_value


@main_bp.route('/export_report/<scan_id>/<export_format>')
@login_required
def export_report_route(scan_id, export_format):
    if export_format not in {"json", "csv", "sarif"}:
        abort(404)

    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    reconcile_scan_state(scan)
    db.session.refresh(scan)

    redis_status = ""
    try:
        if redis_client is not None:
            redis_status = redis_client.hget(f"scan:{scan_id}", "status") or ""
    except Exception:
        logger.debug("Unable to read cached status for export %s.", scan_id, exc_info=True)

    status = _resolve_scan_status(scan.status, redis_status)
    if status not in {"completed", "partial", "error", "aborted"}:
        flash("التقرير غير جاهز للتصدير بعد.", "warning")
        return redirect(url_for("main.scan_progress_route", scan_id=scan_id))

    warning = None
    try:
        results = json.loads(scan.results or "{}")
        if not isinstance(results, dict):
            raise ValueError("Persisted report is not an object.")
    except (TypeError, ValueError, json.JSONDecodeError):
        results = {}
        warning = "تعذر تحميل التقرير المحفوظ بالكامل؛ ملف التصدير يحتوي البيانات الصالحة المتبقية فقط."

    bundle = _build_safe_export_bundle(scan, results, status, warning)
    safe_id = "".join(char for char in str(scan.id) if char.isalnum() or char in "-_")[:48] or "scan"

    if export_format == "json":
        response = make_response(json.dumps(bundle, ensure_ascii=False, indent=2, allow_nan=False))
        response.headers["Content-Type"] = "application/json; charset=utf-8"
        response.headers["Content-Disposition"] = f'attachment; filename="ethical-scanner-{safe_id}.json"'
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "private, no-store"
        return response

    if export_format == "sarif":
        # SARIF 2.1.0 — معيار تبادل نتائج التحليل الثابت (GitHub Code Scanning
        # وAzure DevOps). يُبنى من نفس الحزمة الآمنة أعلاه حصراً، فلا يمر بأي
        # بيانات خام مهما كان مصدرها.
        try:
            sarif_log = build_sarif_log(bundle)
            sarif_payload = json.dumps(sarif_log, ensure_ascii=False, indent=2, allow_nan=False)
        except (TypeError, ValueError) as exc:
            logger.error("SARIF export failed for scan %s: %s", scan_id, exc)
            abort(500)
        response = make_response(sarif_payload)
        response.headers["Content-Type"] = "application/sarif+json; charset=utf-8"
        response.headers["Content-Disposition"] = f'attachment; filename="ethical-scanner-{safe_id}.sarif"'
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "private, no-store"
        return response

    output = io.StringIO(newline="")
    columns = (
        "finding_no", "name", "severity", "cwe", "cvss_score", "confidence",
        "owasp_2021", "wstg", "description", "remediation", "method", "parameter",
        "input_location", "evidence_origin", "status_code", "response_hash",
        "source_engines", "correlation_status", "correlation_endpoint_type",
        "relationship_types", "related_input_field_keys",
        "verification_status", "evidence_strength", "verification_mode",
    )
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for index, finding in enumerate(bundle["findings"], start=1):
        evidence = finding.get("evidence", {})
        compliance = finding.get("compliance", {})
        writer.writerow({
            "finding_no": index,
            "name": _csv_safe_cell(finding.get("name")),
            "severity": _csv_safe_cell(finding.get("severity")),
            "cwe": _csv_safe_cell(finding.get("cwe")),
            "cvss_score": _csv_safe_cell(finding.get("cvss_score", finding.get("cvss"))),
            "confidence": _csv_safe_cell(finding.get("confidence")),
            "owasp_2021": _csv_safe_cell(compliance.get("owasp_2021", {}).get("id")),
            "wstg": _csv_safe_cell(" ".join(compliance.get("wstg", []))),
            "description": _csv_safe_cell(finding.get("description")),
            "remediation": _csv_safe_cell(finding.get("remediation")),
            "method": _csv_safe_cell(evidence.get("method")),
            "parameter": _csv_safe_cell(evidence.get("parameter") or evidence.get("parameter_name")),
            "input_location": _csv_safe_cell(evidence.get("input_location")),
            "evidence_origin": _csv_safe_cell(evidence.get("url")),
            "status_code": _csv_safe_cell(evidence.get("status_code", evidence.get("response_status"))),
            "response_hash": _csv_safe_cell(evidence.get("response_hash")),
            "source_engines": _csv_safe_cell(", ".join(finding.get("source_modules", []))),
            "correlation_status": _csv_safe_cell(finding.get("correlation", {}).get("status")),
            "correlation_endpoint_type": _csv_safe_cell(finding.get("correlation", {}).get("endpoint_type")),
            "relationship_types": _csv_safe_cell(", ".join(finding.get("correlation", {}).get("relationship_types", []))),
            "related_input_field_keys": _csv_safe_cell(", ".join(finding.get("correlation", {}).get("related_input_field_keys", []))),
            "verification_status": _csv_safe_cell(finding.get("verification", {}).get("verification_status")),
            "evidence_strength": _csv_safe_cell(finding.get("verification", {}).get("evidence_strength")),
            "verification_mode": _csv_safe_cell(finding.get("verification", {}).get("verification_mode")),
        })

    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="ethical-scanner-{safe_id}.csv"'
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"
    return response


# ========================= Findings Lifecycle (RBVM) =========================

_FINDINGS_SEVERITIES = ("critical", "high", "medium", "low", "info")
_FINDINGS_PAGE_SIZE = 25


@main_bp.route('/findings')
@login_required
@limiter.limit("60 per minute")
def findings_route():
    """واجهة إدارة دورة حياة النتائج: كل نتائج المستخدم عبر الفحوصات.

    تعرض الصفوف المستمرة في جدول vulnerability (وليس JSON التقرير)، مع
    تصنيف OWASP/WSTG لكل نتيجة، وروابط تغيير الحالة وفق الانتقالات
    القانونية فقط. الملكية مفروضة عبر ربط Scan.user_id في كل استعلام.
    """
    status_filter = (request.args.get('status') or '').strip()
    severity_filter = (request.args.get('severity') or '').strip().lower()
    page = request.args.get('page', 1, type=int)
    if page is None or page < 1:
        page = 1
    page = min(page, 1000)

    base_query = Vulnerability.query.join(Scan, Vulnerability.scan_id == Scan.id).filter(
        Scan.user_id == current_user.id
    )
    if status_filter in Vulnerability.ALLOWED_STATUSES:
        base_query = base_query.filter(Vulnerability.status == status_filter)
    else:
        status_filter = ""
    if severity_filter in _FINDINGS_SEVERITIES:
        base_query = base_query.filter(func.lower(Vulnerability.severity) == severity_filter)
    else:
        severity_filter = ""

    total_count = base_query.count()
    rows = (
        base_query.order_by(Vulnerability.last_seen.desc(), Vulnerability.id.desc())
        .limit(_FINDINGS_PAGE_SIZE)
        .offset((page - 1) * _FINDINGS_PAGE_SIZE)
        .all()
    )

    findings_view = []
    for row in rows:
        classification = classify_finding({"name": row.name, "cwe": row.cwe})
        allowed_next = sorted(
            Vulnerability.ALLOWED_TRANSITIONS.get(row.status, frozenset())
        )
        scan_row = getattr(row, "scan", None)
        findings_view.append({
            "row": row,
            "compliance": classification,
            "allowed_next": allowed_next,
            "scan_status": scan_row.status if scan_row is not None else "",
            "scan_target": scan_row.target_url if scan_row is not None else "",
        })

    status_counts = dict(
        db.session.query(Vulnerability.status, func.count(Vulnerability.id))
        .join(Scan, Vulnerability.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
        .group_by(Vulnerability.status)
        .all()
    )

    form = FindingStatusForm()
    return render_template(
        'findings.html',
        findings=findings_view,
        total_count=total_count,
        page=page,
        per_page=_FINDINGS_PAGE_SIZE,
        status_filter=status_filter,
        severity_filter=severity_filter,
        status_counts=status_counts,
        allowed_statuses=sorted(Vulnerability.ALLOWED_STATUSES),
        severities=_FINDINGS_SEVERITIES,
        form=form,
    )


@main_bp.route('/findings/<int:vuln_id>/status', methods=['POST'])
@login_required
@limiter.limit("30 per minute")
def finding_status_route(vuln_id):
    """تحديث حالة نتيجة واحدة وفق انتقالات دورة الحياة القانونية.

    - الملكية: الاستعلام مقيد بربط scan.user_id — نتيجة غيرك تعني 404.
    - الانتقالات: خارج خريطة ALLOWED_TRANSITIONS يعني رفضاً صريحاً.
    - CSRF: نموذج WTForms كامل (FindingStatusForm).
    """
    form = FindingStatusForm()
    if not form.validate_on_submit():
        flash("تعذر التحقق من صحة الطلب (CSRF أو حقول ناقصة).", "danger")
        return redirect(url_for('main.findings_route')), 400

    new_status = (form.status.data or '').strip()
    vuln = (
        Vulnerability.query.join(Scan, Vulnerability.scan_id == Scan.id)
        .filter(Vulnerability.id == vuln_id, Scan.user_id == current_user.id)
        .first()
    )
    if vuln is None:
        abort(404)

    if not Vulnerability.can_transition(vuln.status, new_status):
        flash(
            f"انتقال حالة غير قانوني: من «{vuln.status}» إلى «{new_status}». "
            "راجع دورة الحياة المسموحة.",
            "warning",
        )
        return redirect(url_for('main.findings_route')), 400

    try:
        vuln.status = new_status
        db.session.commit()
        flash(f"تم تحديث حالة النتيجة إلى «{new_status}». ", "success")
    except IntegrityError:
        db.session.rollback()
        logger.exception("Failed to update status of finding %s", vuln_id)
        flash("تعذر حفظ الحالة الجديدة. راجع السجلات.", "danger")

    return redirect(url_for('main.findings_route'))


# ========================= OAuth Login =========================
@main_bp.route('/login/<provider>')
def oauth_login(provider):
    oauth_instance = current_app.extensions.get('authlib.integrations.flask_client')
    if not oauth_instance:
        abort(500, "OAuth not configured.")

    client = getattr(oauth_instance, provider, None)
    if not client:
        flash(f"مزود الخدمة '{provider}' غير مدعوم أو لم يتم إعداده.", "danger")
        return redirect(url_for('main.login_route'))

    redirect_uri = url_for('main.oauth_callback', provider=provider, _external=True)
    return client.authorize_redirect(redirect_uri)


@main_bp.route('/login/<provider>/callback')
def oauth_callback(provider):
    oauth_instance = current_app.extensions.get('authlib.integrations.flask_client')
    client = getattr(oauth_instance, provider, None) if oauth_instance else None
    if not client or provider not in {'google', 'github'}:
        abort(404)

    try:
        token = client.authorize_access_token()
        email, name = None, None

        if provider == 'google':
            user_info = client.parse_id_token(token)
            if not isinstance(user_info, dict) or user_info.get('email_verified') is not True:
                raise ValueError("Google did not attest that the email address is verified.")
            email = user_info.get('email')
            name = user_info.get('name')

        elif provider == 'github':
            profile_response = client.get('user')
            profile = profile_response.json() if profile_response else {}
            name = profile.get('name') or profile.get('login')

            emails_response = client.get('user/emails')
            emails = emails_response.json() if emails_response else []
            if not isinstance(emails, list):
                emails = []
            verified_emails = [
                item for item in emails
                if isinstance(item, dict)
                and item.get('verified') is True
                and isinstance(item.get('email'), str)
                and item['email'].strip()
            ]
            selected_email = next(
                (item for item in verified_emails if item.get('primary') is True),
                verified_emails[0] if verified_emails else None,
            )
            email = selected_email.get('email') if selected_email else None

        if not isinstance(email, str):
            raise ValueError("The identity provider did not return a verified email address.")
        email = email.strip().casefold()
        if not email or len(email) > 120 or '@' not in email:
            raise ValueError("The identity provider returned an invalid email address.")

    except Exception as exc:
        # Do not log provider response bodies or tokens; they may contain credentials.
        logger.warning(
            "OAuth callback rejected for provider '%s' (%s).",
            provider,
            type(exc).__name__,
        )
        flash(
            'تعذر التحقق من البريد الإلكتروني لدى مزود الهوية. استخدم بريداً موثقاً ثم أعد المحاولة.',
            'danger',
        )
        return redirect(url_for('main.login_route'))

    user = User.query.filter(func.lower(User.email) == email).first()
    if not user:
        base_username = str(name or email.split('@', 1)[0]).strip()[:72] or 'oauth-user'
        new_username = base_username
        while User.query.filter_by(username=new_username).first():
            new_username = f"{base_username[:72]}-{uuid.uuid4().hex[:6]}"

        user = User(email=email, username=new_username, is_email_confirmed=True)
        # Provider verification is required before this account can be marked confirmed.
        user.set_password(secrets.token_urlsafe(32))
        db.session.add(user)
        db.session.commit()
        flash(f'تم إنشاء حسابك بنجاح باستخدام {provider.capitalize()}!', 'success')

    # OAuth is a first factor only. Preserve the local TOTP requirement on
    # accounts that have enabled application-managed two-factor authentication.
    if user.is_2fa_enabled:
        already_authenticated_as_user = (
            current_user.is_authenticated
            and str(current_user.get_id()) == str(user.id)
        )
        if not already_authenticated_as_user:
            if current_user.is_authenticated:
                logout_user()
            session.pop('user_id_for_2fa', None)
            session['user_id_for_2fa'] = user.id
            return redirect(url_for('main.verify_2fa_route'))

    session.pop('user_id_for_2fa', None)
    login_user(user)
    flash(f'أهلاً بك مرة أخرى، {user.username}!', 'success')
    return redirect(url_for('main.index_route'))