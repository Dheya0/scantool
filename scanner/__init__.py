# /scanner/__init__.py

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from scanner import utils
import click
import redis
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, Blueprint
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_mail import Mail
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.engine import make_url

# --- 1. Load Environment Variables ---
load_dotenv()

# --- 2. Initialize Extensions (Unattached) ---
db = SQLAlchemy()
migrate = Migrate()
mail = Mail()
login_manager = LoginManager()
oauth = OAuth()
csrf = CSRFProtect()

# [فحص 2026-12 — نتيجة M7] يُنشأ كائن Limiter مرة واحدة هنا (وليس None) حتى تعمل
# مُزخرِفات @limiter.limit في main_routes وapi_routes عند الاستيراد، ثم يُربط
# بالتطبيق في _initialize_extensions (مع Redis إن توفر وإلا memory).
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
)

talisman = Talisman()
redis_client = None

# --- 3. Create Blueprints ---
main_bp = Blueprint('main', __name__)
# [فحص 2026-12 — نتيجة C1] بادئة واحدة موحدة: كان التعريف هنا (/api/1) يتصادم مع
# إعادة التعريف في api_routes.py (/api/v1) فتُحجب كل مسارات الـ API (404 دائماً).
api_bp = Blueprint('api_v1', __name__, url_prefix='/api/v1')


# ========================================================================
#                            Application Factory
# ========================================================================
def create_app():
    """
    Constructs and configures the core Flask application using the Application Factory pattern.
    This is the central entry point for creating app instances for running or testing.
    """
    app = Flask(__name__, instance_relative_config=True)

    # Docker Compose binds the web port to loopback and expects a trusted TLS
    # reverse proxy in production. Trust exactly one proxy hop only when the
    # operator explicitly enables it; direct clients cannot spoof request scheme.
    trust_proxy = os.getenv("SCANNER_TRUST_PROXY", "0").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if trust_proxy:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=1,
            x_proto=1,
            x_host=1,
        )

    _load_configuration(app)
    _initialize_extensions(app)
    _register_app_components(app)

    # Render's health checker must not hit the rate-limited homepage.
    # The endpoint is intentionally lightweight and independent of the
    # Redis-backed user rate limiter to avoid restarting a healthy instance.
    @app.get("/healthz")
    @limiter.exempt
    def healthz():
        return "ok", 200, {"Cache-Control": "no-store"}

    # [إصلاح 2026-12 — خطأ "no such table: user"] إنشاء الجداول تلقائياً في أول تشغيل
    _ensure_database_tables(app)
    _recover_orphaned_scans(app)
    app.jinja_env.filters['datetime'] = utils.format_datetime_filter
    # Final security check before returning the app instance.
    if os.getenv('FLASK_ENV') == 'production' and app.config['SECRET_KEY'] == 'a-super-secret-key-for-development':
        app.logger.warning(
            "SECURITY WARNING: Using a default SECRET_KEY in a production environment. This is highly insecure and must be changed.")

    @app.context_processor
    def inject_datetime():
        return {'datetime': datetime}

    return app


# ========================================================================
#                            Helper Functions
# ========================================================================

def _resolve_database_uri(app: Flask) -> str:
    """[إصلاح 2026-12 — خطأ "Could not parse SQLAlchemy URL"] رابط لا يقتل التطبيق عند الإقلاع.

    كان سطر DATABASE_URL= (قيمة فارغة، كما في .env.example القديم) يجعل
    os.getenv('DATABASE_URL', default) يعيد سلسلة فارغة بدل الافتراضي — لأن
    المتغير "مضبوط" ولو بقيمة فارغة — فتنهار db.init_app فوراً. الآن:
    القيمة الفارغة/البيضاء تُعامل كغير مضبوطة، والرابط التالف يسقط إلى
    SQLite الافتراضية مع تحذير واضح بدل قتل التشغيل.
    """
    default_uri = 'sqlite:///' + Path(app.instance_path, 'scanner_app.db').as_posix()

    raw = (os.getenv('DATABASE_URL') or '').strip()
    if not raw:
        return default_uri

    # Render provides postgres:// URLs; select psycopg v3 explicitly because
    # requirements install psycopg[binary], not the legacy psycopg2 driver.
    if raw.startswith('postgres://'):
        raw = 'postgresql+psycopg://' + raw[len('postgres://'):]
    elif raw.startswith('postgresql://'):
        raw = 'postgresql+psycopg://' + raw[len('postgresql://'):]

    try:
        # تحليل نحوي + قابلية تحميل المحرك (dialect): روابط مثل file:/... تعبر
        # make_url لكنها تنفجر عند أول استعلام فعلي — تُسقط الآن للأسفل بأمان.
        make_url(raw).get_dialect()
        return raw
    except Exception as exc:
        app.logger.warning('Invalid DATABASE_URL %r -- falling back to default %s (%s)',
                           raw, default_uri, exc)
        return default_uri


def _load_configuration(app: Flask):
    """Loads configuration from environment variables and mappings into the Flask app."""
    os.makedirs(app.instance_path, exist_ok=True)  # Ensure instance folder exists

    is_production = os.getenv('FLASK_ENV') == 'production'
    configured_secret = (os.getenv('FLASK_SECRET_KEY') or '').strip()
    development_secret = 'a-super-secret-key-for-development'

    if is_production:
        if (
            not configured_secret
            or configured_secret == development_secret
            or configured_secret.lower().startswith(("change-me", "replace-with", "your-secret"))
            or len(configured_secret) < 32
        ):
            raise RuntimeError(
                "Production startup refused: FLASK_SECRET_KEY must be a unique random value "
                "of at least 32 characters. Generate one with secrets.token_urlsafe(48)."
            )

    app.config.from_mapping(
        SECRET_KEY=configured_secret or development_secret,
        SQLALCHEMY_DATABASE_URI=_resolve_database_uri(app),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        TEMPLATES_AUTO_RELOAD=not is_production,

        MAIL_SERVER=os.getenv('MAIL_SERVER'),
        MAIL_PORT=int(os.getenv('MAIL_PORT', 587)),
        MAIL_USE_TLS=os.getenv('MAIL_USE_TLS', 'true').lower() in ['true', '1', 't'],
        MAIL_USERNAME=os.getenv('MAIL_USERNAME'),
        MAIL_PASSWORD=os.getenv('MAIL_PASSWORD'),
        SUPPORT_EMAIL=os.getenv('SUPPORT_EMAIL'),

        # [IMPROVEMENT] Stricter security settings for cookies.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        REMEMBER_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=is_production,
        REMEMBER_COOKIE_SECURE=is_production,
    )


def _initialize_extensions(app: Flask):
    """Initializes all Flask extensions with the app instance."""
    global redis_client

    db.init_app(app)
    migrate.init_app(app, db)
    mail.init_app(app)
    login_manager.init_app(app)
    oauth.init_app(app)
    csrf.init_app(app)

    _configure_login_manager()
    _connect_to_redis(app)

    # Flask-Limiter reads storage from Flask config during init_app();
    # storage_uri is a Limiter constructor argument, not an init_app argument.
    # Configure it before initialization so each app instance gets its own
    # Redis-backed storage without changing the shared decorator object.
    app.config["RATELIMIT_STORAGE_URI"] = (
        os.getenv("REDIS_URL") if redis_client else "memory://"
    )
    limiter.init_app(app)

    is_production = os.getenv('FLASK_ENV') == 'production'
    force_https_setting = os.getenv("SCANNER_FORCE_HTTPS")
    force_https = (
        is_production
        if force_https_setting is None
        else force_https_setting.strip().lower() in {"1", "true", "yes", "on"}
    )

    # تحديث سياسة أمان المحتوى (CSP) لتتوافق مع متطلبات الواجهة الحديثة
    csp = {
        'default-src': ["'self'"],
        'script-src': [
            "'self'",
            'https://cdn.jsdelivr.net',
            # السماح بالسكربتات المضمنة في التطوير لتسهيل الأمور، وفي الإنتاج نعتمد على Nonce
            "'unsafe-inline'" if not is_production else "'strict-dynamic'"
        ],
        'style-src': [
            "'self'",
            'https://cdn.jsdelivr.net',
            'https://fonts.googleapis.com',
            "'unsafe-inline'"  # Bootstrap يحتاج هذا
        ],
        'font-src': ["'self'", 'https://fonts.gstatic.com', 'https://cdn.jsdelivr.net', 'data:'],
        # [الإصلاح 1] السماح بتحميل الصور من ui-avatars
        'img-src': ["'self'", 'data:', 'https://ui-avatars.com'],
        # [الإصلاح 2] السماح للـ API ولـ Source Maps بالاتصال
        'connect-src': ["'self'", 'https://cdn.jsdelivr.net']
    }

    talisman.init_app(
        app,
        force_https=force_https,
        content_security_policy=csp,
        permissions_policy={},
        # في بيئة التطوير، قد لا نحتاج إلى فرض Nonce صارم لتسهيل العمل
        content_security_policy_nonce_in=['script-src'] if is_production else []
    )


    _register_oauth_providers(oauth)

def _configure_login_manager():
    """Sets up Flask-Login configurations."""
    login_manager.login_view = 'main.login_route'
    login_manager.login_message = "الرجاء تسجيل الدخول للوصول إلى هذه الصفحة."
    login_manager.login_message_category = "info"

def _connect_to_redis(app: Flask):
    """Establishes and pings the connection to Redis."""
    global redis_client
    try:
        redis_url = os.getenv('REDIS_URL')
        if not redis_url:
            app.logger.warning("REDIS_URL not set. Redis features will be disabled.")
            redis_client = None
            return
        redis_client = redis.from_url(redis_url, decode_responses=True)
        redis_client.ping()
        app.logger.info("Successfully connected to Redis.")
    except Exception as e:
        app.logger.warning(f"Could not connect to Redis. Reason: {e}. Redis features will be disabled.")
        redis_client = None

def _register_oauth_providers(oauth_instance: OAuth):
    """Dynamically registers OAuth providers based on environment variables."""
    google_id, google_secret = os.getenv('GOOGLE_CLIENT_ID'), os.getenv('GOOGLE_CLIENT_SECRET')
    if google_id and google_secret:
        oauth_instance.register(
            name='google', client_id=google_id, client_secret=google_secret,
            server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
            client_kwargs={'scope': 'openid email profile'}
        )

    github_id, github_secret = os.getenv('GITHUB_CLIENT_ID'), os.getenv('GITHUB_CLIENT_SECRET')
    if github_id and github_secret:
        # [فحص 2026-12 — M7] استخدام المثيل الممرر بدلاً من المتغير العام oauth (كان يعمل بالمصادفة)
        oauth_instance.register(
            name='github', client_id=github_id, client_secret=github_secret,
            access_token_url='https://github.com/login/oauth/access_token',
            authorize_url='https://github.com/login/oauth/authorize',
            api_base_url='https://api.github.com/',
            client_kwargs={'scope': 'user:email read:user'}
        )

def _register_app_components(app: Flask):
    """
    Imports and registers models and blueprints.
    This must be done inside the app context to avoid circular imports.
    """
    with app.app_context():
        # Import models first so that routes can use them
        from . import models

        # Import route files which use the globally defined blueprints
        from . import main_routes
        from . import api_routes

        app.register_blueprint(main_bp)
        # الـ API يوثَّق بمفتاح X-API-Key (غير اعتمادي) فلا يخضع لـ CSRF — وإلا رُفضت كل نداءاته بـ 400
        csrf.exempt(api_bp)
        app.register_blueprint(api_bp)

        # [إصلاح 2026-12] أمر صريح لتهيئة القاعدة يدوياً: flask --app run init-db
        @app.cli.command('init-db')
        def init_db_command():
            """إنشاء جداول قاعدة البيانات من النماذج (آمن للتكرار)."""
            db.create_all()
            click.echo('Database tables created/verified.')

        # [Dead-letter 2026-12] أوامر المشغّل: flask --app run.py dead-letter
        # list|inspect|requeue|discard — مراجعة فشل المهام الدائم وإعادتها صراحةً.
        from . import dead_letter as dead_letter_module
        dead_letter_module.register_cli(app)

        # Set up the user loader for Flask-Login
        @login_manager.user_loader
        def load_user(user_id):
            try:
                return db.session.get(models.User, int(user_id))
            except (ValueError, TypeError):
                return None


def _ensure_database_tables(app: Flask):
    """[إصلاح 2026-12 — خطأ "no such table: user"] إنشاء الجداول تلقائياً في أول تشغيل.

    لم يكن في المستودع أي create_all ولا إرشاد لتنفيذ flask db upgrade، فأي
    clone جديد كان ينهار عند أول تسجيل حساب. الآن: إن كان جدول user غير
    موجود (قاعدة فارغة) تُنشأ كل الجداول من النماذج ويُختم أليكُمبيك برأس
    سلسلة الترحيلات حتى يبقى flask db upgrade صالحاً بعدها. القاعدة المُدارة
    بـ Alembic (يوجد جدول alembic_version) لا تُلمس، والسلوك كله يُعطَّل
    بـ AUTO_CREATE_TABLES=0.
    """
    if (os.getenv('AUTO_CREATE_TABLES', '1').strip().lower() in ('0', 'false', 'no')):
        return
    try:
        with app.app_context():
            inspector = sa_inspect(db.engine)
            if inspector.has_table('user'):
                return
            if inspector.has_table('alembic_version'):
                app.logger.info('Alembic-managed database detected -- auto-create skipped '
                                '(run: flask db upgrade).')
                return
            db.create_all()
            app.logger.info('First run: database tables created at %s',
                            app.config['SQLALCHEMY_DATABASE_URI'])
            try:
                from flask_migrate import stamp
                stamp()  # ختم برأس السلسلة كي لا تتعارض الترقيات مستقبلاً
            except Exception as exc:
                app.logger.debug('Alembic stamp skipped: %s', exc)
    except Exception as exc:
        app.logger.warning('Auto table creation skipped: %s', exc)


def _recover_orphaned_scans(app: Flask):
    """Reconcile scan rows with durable RQ jobs on web-process startup.

    Worker processes must never mark queued/running jobs as orphaned. The web
    process also fails closed: when Redis is unavailable it does not rewrite
    scan states because it cannot prove that the durable job is absent.
    """
    recovery_stats = {
        "status": "starting",
        "candidate_count": 0,
        "recovered": 0,
        "inspection_errors": 0,
    }
    app.extensions["scan_recovery"] = recovery_stats

    role = os.getenv("SCANNER_ROLE", "web").strip().lower()
    if role == "worker":
        recovery_stats.update({"status": "skipped", "reason": "worker_role"})
        return 0
    if redis_client is None:
        recovery_stats.update({"status": "skipped", "reason": "redis_unavailable"})
        app.logger.warning("Scan recovery skipped: Redis is unavailable; job ownership cannot be verified.")
        return 0

    try:
        from .queueing import get_scan_queue, payload_key, rq_status_value
        from . import dead_letter

        queue = get_scan_queue()
        with app.app_context():
            from .models import Scan

            candidates = db.session.query(Scan).filter(
                Scan.status.in_(["queued", "running"])
            ).all()
            recovered = 0
            recovered_ids = []
            # [Dead-letter 2026-12] قرار لكل فحص: هل بدأ تنفيذه فعلاً؟
            # (row_status قبل التعديل + وجود نبض عامل في حالة الفحص).
            started_scans = set()
            candidate_count = len(candidates)
            recovery_stats["candidate_count"] = candidate_count
            active_statuses = {"queued", "started", "deferred", "scheduled"}

            for scan in candidates:
                job = queue.fetch_job(scan.id)
                job_status = None
                if job is not None:
                    try:
                        job_status = rq_status_value(job.get_status(refresh=True))
                    except Exception:
                        # Unknown is not the same as missing. Preserve the row
                        # and encrypted payload until RQ can be inspected again.
                        recovery_stats["inspection_errors"] += 1
                        app.logger.exception("Unable to inspect RQ job for scan %s", scan.id)
                        continue

                if job_status in active_statuses:
                    continue

                # No RQ job, a failed/stopped job, or a finished job whose scan
                # row was never finalized means the row is stale.
                row_status_at_failure = scan.status
                scan.status = "error"
                recovery_reason = "No active durable worker job was found at startup."
                try:
                    results = json.loads(scan.results or "{}")
                    if not isinstance(results, dict):
                        results = {}
                except (json.JSONDecodeError, TypeError):
                    results = {}

                results.setdefault("scan_id", scan.id)
                results.setdefault("target", scan.target_url)
                results.setdefault("scan_time", datetime.now(timezone.utc).isoformat())
                results.setdefault("vulnerabilities", [])
                results.setdefault("risk_score", 0)
                stats = results.get("scan_stats")
                if not isinstance(stats, dict):
                    stats = {}
                stats["status"] = "error"
                stats["recovery_reason"] = recovery_reason
                results["scan_stats"] = stats
                scan.results = json.dumps(results, ensure_ascii=False)
                redis_client.hset(f"scan:{scan.id}", mapping={
                    "status": "error",
                    "phase": "Recovered After Worker Interruption",
                })
                redis_client.rpush(
                    f"scan_log:{scan.id}",
                    "[RECOVERY] No active durable worker job was found; scan marked as error."
                )
                redis_client.ltrim(f"scan_log:{scan.id}", -200, -1)
                recovered += 1
                recovered_ids.append(scan.id)
                if (
                    row_status_at_failure != "queued"
                    or dead_letter.scan_ever_started(redis_client, scan.id)
                ):
                    started_scans.add(scan.id)

            if recovered:
                db.session.commit()
                # Remove encrypted credentials for jobs that no longer have an
                # active durable worker. Result snapshots remain in PostgreSQL.
                # [Dead-letter 2026-12] ما بدأ تنفيذه تُحذف حمولته (منع إعادة
                # التشغيل)؛ وما لم يبدأ قط تُحفظ حمولته المشفرة لمدة الاحتفاظ
                # ليتمكن المشغّل من إعادة إدراجه صراحةً عبر أداة dead-letter.
                for scan_id in recovered_ids:
                    if scan_id in started_scans:
                        redis_client.delete(payload_key(scan_id))
                        payload_preserved = False
                    else:
                        redis_client.expire(
                            payload_key(scan_id), dead_letter.retention_seconds()
                        )
                        payload_preserved = bool(
                            redis_client.get(payload_key(scan_id))
                        )
                    dead_letter.record_dead_letter(
                        redis_client,
                        scan_id,
                        "worker_job_missing_or_terminal",
                        "No active durable worker job was found at startup.",
                        row_status=(
                            "running" if scan_id in started_scans else "queued"
                        ),
                        payload_preserved=payload_preserved,
                    )
                app.logger.warning("Startup recovery marked %s orphaned scan(s) as error.", recovered)
            recovery_stats.update({
                "status": "partial" if recovery_stats["inspection_errors"] else "completed",
                "candidate_count": candidate_count,
                "recovered": recovered,
            })
            app.logger.info(
                "Startup scan recovery inspected %s queued/running row(s); recovered %s orphan(s).",
                candidate_count,
                recovered,
            )
            return recovered
    except Exception as exc:
        recovery_stats.update({
            "status": "error",
            "error_type": type(exc).__name__,
            "error_name": getattr(exc, "name", None),
        })
        app.logger.exception("Durable scan recovery failed: %s", exc)
        try:
            with app.app_context():
                db.session.rollback()
        except Exception:
            pass
        return 0
