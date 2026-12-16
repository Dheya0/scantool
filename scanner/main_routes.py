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
from urllib.parse import urlsplit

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
            if next_page and next_page.startswith('/'):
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