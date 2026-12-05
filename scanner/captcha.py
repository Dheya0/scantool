import hmac
import hashlib
import secrets
import time
import os
import logging

logger = logging.getLogger(__name__)

# [أمان] المفتاح يجب أن يأتي من البيئة. عند غيابه نولّد مفتاحًا عشوائيًا خاصًا بهذه
# العملية حتى لا يكون التوقيع قابلاً للتزوير بمفتاح افتراضي معروف (كان
# 'super_secret_key_change_me' يسمح بتزوير توقيعات صالحة).
_env_secret = os.getenv('CAPTCHA_SECRET_KEY')
if not _env_secret:
    logger.warning("CAPTCHA_SECRET_KEY is not set. Using a per-process random secret "
                   "(captcha signatures will not survive restarts). Set CAPTCHA_SECRET_KEY in .env.")
    _env_secret = secrets.token_urlsafe(32)
SECRET_KEY = _env_secret.encode()


def calculate_captcha(num1, operator, num2):
    if operator == '+':
        return num1 + num2
    elif operator == '-':
        return num1 - num2

def get_client_ip(request):
    # يدعم reverse proxies (مثل Nginx / Cloudflare)
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or ''

def generate_fingerprint(request, nonce=''):
    # [أمان] ربط التوقيع بـ nonce خاص بالجلسة يمنع إعادة استخدام الإجابة
    # عبر جلسات أخرى (Replay)، لأن البصمة كانت تعتمد فقط على IP+UA القابلين للتزوير.
    ip = get_client_ip(request)
    ua = request.headers.get('User-Agent', '')
    raw = f"{ip}|{ua}|{nonce}".encode()
    return hashlib.sha256(raw).hexdigest()

def sign_captcha(answer, timestamp, fingerprint):
    message = f"{answer}:{timestamp}:{fingerprint}".encode()
    return hmac.new(SECRET_KEY, message, hashlib.sha256).hexdigest()

def verify_captcha(user_input, stored_signature, timestamp, fingerprint, max_age=300):
    # تحقق من الصلاحية الزمنية
    if time.time() - timestamp > max_age:
        return False

    expected_sig = sign_captcha(user_input, timestamp, fingerprint)
    return hmac.compare_digest(expected_sig, stored_signature)
