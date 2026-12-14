import logging
from functools import wraps
from flask import request, jsonify
from .models import User, hash_api_key
from . import db, redis_client

logger = logging.getLogger(__name__)

API_KEY_CACHE_TTL_SECONDS = 300


def _cache_key_for_key_hash(key_hash: str) -> str:
    """Redis cache key derived from the key hash; the raw key never lands in Redis."""
    return f"api_key:{key_hash}"


def _lookup_user_by_hash(api_key: str):
    """Resolve an API key through its hash, upgrading legacy plaintext rows in place."""
    key_hash = hash_api_key(api_key)

    user = User.query.filter_by(api_key_hash=key_hash).first()
    if user is not None:
        return user

    # [ترحيل شفاف] قواعد بيانات أُنشئت قبل التجزئة (create_all بدون alembic):
    # آخر مرة يُقرأ فيها المفتاح الصريح؛ يُستبدل فورًا بتجزئة + NULL.
    legacy = User.query.filter_by(api_key=api_key).first()
    if legacy is not None:
        legacy.set_api_key(api_key)
        try:
            db.session.commit()
            logger.info(
                "Upgraded legacy plaintext API key to hashed storage for user %s.",
                legacy.id,
            )
        except Exception:
            db.session.rollback()
            logger.exception("Legacy API-key upgrade failed; hash lookup remains authoritative.")
        return legacy

    return None


def api_auth_required(func):
    """
    Decorator enforcing API access via X-API-Key ONLY.

    [أمان] تمت إزالة مسار مصادقة الجلسة (Session Cookie) عمدًا:
    السماح بكلا الاثنين مع إعفاء الـ API من CSRF يفتح ثغرة CSRF
    تتيح للمهاجم إنشاء فحوصات باسم مستخدم متصفح مسجل الدخول.
    الـ API يعمل بمفتاح API حصرًا، والواجهة ويب تعمل بالجلسة حصرًا.

    [تحصين 2026-12] لا يُخزَّن المفتاح صريحًا في القاعدة ولا في مفاتيح Redis؛
    المطابقة تتم عبر SHA-256 للمفتاح المقدَّم، والعرض في الواجهة عبر البادئة فقط.
    """
    @wraps(func)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key', '').strip()
        if not api_key:
            return jsonify({
                'error': 'Unauthorized',
                'message': 'Authentication required. Provide a valid X-API-Key header.'
            }), 401

        key_hash = hash_api_key(api_key)
        cache_key = _cache_key_for_key_hash(key_hash)

        # Cache API key validation in Redis for faster repeated lookups.
        # [موثوقية] أي فشل في Redis يجب ألا يكسر المصادقة — نرجع للاستعلام المباشر.
        user = None
        user_id = None
        if redis_client:
            try:
                user_id = redis_client.get(cache_key)
            except Exception:
                user_id = None

        if user_id:
            try:
                user = db.session.get(User, int(user_id))
            except (ValueError, TypeError):
                user = None

        if user is None:
            user = _lookup_user_by_hash(api_key)
            if user and redis_client:
                try:
                    redis_client.setex(cache_key, API_KEY_CACHE_TTL_SECONDS, user.id)
                except Exception:
                    pass

        if user:
            return func(user, *args, **kwargs)

        return jsonify({
            'error': 'Unauthorized',
            'message': 'Invalid API key.'
        }), 401

    return decorated_function


def invalidate_api_key_cache(key_hash: str) -> None:
    """Immediately revoke a (possibly previous) key's Redis cache entry."""
    if not key_hash or not redis_client:
        return
    try:
        redis_client.delete(_cache_key_for_key_hash(key_hash))
    except Exception:
        logger.warning("API-key cache invalidation failed; entry expires within TTL.", exc_info=True)
