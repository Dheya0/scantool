from functools import wraps
from flask import request, jsonify
from .models import User
from . import db, redis_client


def api_auth_required(func):
    """
    Decorator enforcing API access via X-API-Key ONLY.

    [أمان] تمت إزالة مسار مصادقة الجلسة (Session Cookie) عمدًا:
    السماح بكلا الاثنين مع إعفاء الـ API من CSRF يفتح ثغرة CSRF
    تتيح للمهاجم إنشاء فحوصات باسم مستخدم متصفح مسجل الدخول.
    الـ API يعمل بمفتاح API حصرًا، والواجهة الويب تعمل بالجلسة حصرًا.
    """
    @wraps(func)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key', '').strip()
        if not api_key:
            return jsonify({
                'error': 'Unauthorized',
                'message': 'Authentication required. Provide a valid X-API-Key header.'
            }), 401

        # Cache API key validation in Redis for faster repeated lookups.
        # [موثوقية] أي فشل في Redis يجب ألا يكسر المصادقة — نرجع للاستعلام المباشر.
        cache_key = f"api_key:{api_key}"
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
            user = User.query.filter_by(api_key=api_key).first()
            if user and redis_client:
                try:
                    # Cache user ID for 5 minutes
                    redis_client.setex(cache_key, 300, user.id)
                except Exception:
                    pass

        if user:
            return func(user, *args, **kwargs)

        return jsonify({
            'error': 'Unauthorized',
            'message': 'Invalid API key.'
        }), 401

    return decorated_function
