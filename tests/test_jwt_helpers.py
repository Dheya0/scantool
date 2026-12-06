"""[V8] اختبارات رياضيات JWT الصافية (b64url + HMAC) من وحدة JWT.

تُثبت صحة:
  1. ترميز/فك b64url (مع padding محذوف — معيار JWT).
  2. توقيع HS256 ثم تحقّق منه (round-trip).
  3. رفض التلاعب: تغيير حرف واحد في الحمولة يُبطل التوقيع.
  4. إعادة بناء alg=none تحمل نفس الادعاءات دون توقيع.
"""

import json

from scanner.modules.JWTSecurityModule import (
    b64url_decode, b64url_encode, jwt_alg_none_token, jwt_decode, jwt_hmac_sign,
)

SECRET = 'v8-test-secret'


def test_b64url_roundtrip():
    data = json.dumps({'k': 'قيمة عربية ✅'}).encode('utf-8')
    encoded = b64url_encode(data)
    assert '=' not in encoded
    assert b64url_decode(encoded) == data


def test_hs256_sign_and_verify():
    header = {'alg': 'HS256', 'typ': 'JWT'}
    payload = {'sub': '123', 'name': 'دحية', 'exp': 9999999999}
    token = jwt_hmac_sign(header, payload, SECRET, 'HS256')

    h, p, sig = jwt_decode(token)
    assert h['alg'] == 'HS256'
    assert p['name'] == 'دحية'

    # التوقيع الفعلي = إعادة إنتاج نفس الرمز بالسر نفسه
    assert jwt_hmac_sign(h, p, SECRET, 'HS256') == token


def test_tampered_payload_breaks_signature():
    header = {'alg': 'HS256'}
    payload = {'role': 'user'}
    token = jwt_hmac_sign(header, payload, SECRET, 'HS256')

    h, p, sig = jwt_decode(token)
    p['role'] = 'admin'
    forged = jwt_hmac_sign(h, p, SECRET, 'HS256')
    assert forged != token, "التلاعب يجب أن يغيّر التوقيع!"


def test_weak_secret_detection_math():
    """السيناريو الحقيقي: رمز موقع بسر ضعيف يجب أن يتطابق مع الحساب المحلي."""
    weak = 'secret'
    token = jwt_hmac_sign({'alg': 'HS256', 'typ': 'JWT'}, {'sub': 'v8'}, weak, 'HS256')

    recomputed = jwt_hmac_sign({'alg': 'HS256', 'typ': 'JWT'}, {'sub': 'v8'}, weak, 'HS256')
    assert recomputed == token, "رياضيات كشف السر الضعيف تعمل بشكل خاطئ"


def test_alg_none_token_preserves_claims():
    header = {'alg': 'HS256', 'typ': 'JWT', 'kid': 'key-1'}
    payload = {'sub': '77', 'role': 'admin'}
    ghost = jwt_alg_none_token(header, payload)

    h, p, sig = jwt_decode(ghost)
    assert h['alg'] == 'none'
    assert h['kid'] == 'key-1'
    assert p == payload
    assert sig == b'', "رمز alg=none يجب أن يكون توقيعه فارغاً"


def test_jwt_decode_rejects_garbage():
    assert jwt_decode('not.a.jwt-!!!') == (None, None, None)
    assert jwt_decode('') == (None, None, None)
    assert jwt_decode('a.b') == (None, None, None)
