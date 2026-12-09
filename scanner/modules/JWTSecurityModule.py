"""[V8 — وحدة جديدة] أمان رموز JWT.

تصطاد رموز JWT من الصفحات/سكربتات المكتشفة وملفات تعريف الارتباط، ثم تفحص
بدون أي مكتبة خارجية (رياضيات base64url + HMAC بالـ stdlib):
  1. [Critical] سر توقيع ضعيف — تجربة قائمة أسرار شائعة مقابل التوقيع
     الفعلي *محلياً* (لا تفاعل مع الخادم إطلاقاً — دليل قاطع رياضياً).
  2. [Critical] قبول alg=none — إعادة إصدار الرمز بلا توقيع وإرساله للمسار
     الذي ظهر فيه الرمز، ومقارنة الحالة بخط الأساس.
  3. [Low] غياب exp — رموز لا تنتهي أبداً.

قائمة الأسرار تُقرأ من payloads.json → فئة "jwt" (type=weak-secret).
"""

import base64
import hashlib
import hmac
import json
import re
import uuid
from urllib.parse import urlparse
from ..safe_assessment import is_critical_route_active_test_allowed

from ..base_module import ScannerModule, got_response


# ---------------------------------------------------------------------------
# أدوات JWT الصافية (stdlib فقط) — قابلة للاختبار عبر tests/test_jwt_helpers.py
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + '=' * (-len(segment) % 4))


def jwt_hmac_sign(header: dict, payload: dict, secret: str, alg: str = 'HS256') -> str:
    """يبني رمز HS256/384/512 موقّعاً (يُستخدم للتحقق من الأسرار الضعيفة)."""
    digest = {'HS256': hashlib.sha256, 'HS384': hashlib.sha384, 'HS512': hashlib.sha512}.get(alg)
    if digest is None:
        raise ValueError(f"Unsupported algorithm: {alg}")
    signing_input = f"{b64url_encode(json.dumps(header).encode())}.{b64url_encode(json.dumps(payload).encode())}"
    signature = hmac.new(secret.encode(), signing_input.encode(), digest).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def jwt_decode(token: str):
    """يفك الرمز إلى (header, payload, signature_bytes) — أو (None, None, None)."""
    try:
        h, p, s = token.split('.')
        header = json.loads(b64url_decode(h))
        payload = json.loads(b64url_decode(p))
        return header, payload, b64url_decode(s)
    except Exception:
        return None, None, None


def jwt_alg_none_token(original_header: dict, payload: dict) -> str:
    """يعيد بناء الرمز بتوقيع فارغ (alg=none) مع الحفاظ على الادعاءات."""
    header = dict(original_header or {})
    header['alg'] = 'none'
    return f"{b64url_encode(json.dumps(header).encode())}.{b64url_encode(json.dumps(payload).encode())}."


# ---------------------------------------------------------------------------

class JWTSecurityModule(ScannerModule):
    PHASE = 4

    MAX_TOKENS = 3
    MAX_PAGES = 12
    _JWT_IN_TEXT = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}')

    def run(self):
        self.logger.info("JWT module: hunting tokens...")

        jwt_payloads = self.context.payloads.get('jwt', [])
        weak_secrets = [p.get('value') for p in jwt_payloads if p.get('type') == 'weak-secret' and p.get('value')]

        tokens = self._collect_tokens()
        if not tokens:
            self.logger.info("JWT: no tokens found on the surface. Skipping.")
            return

        for token, source_url in tokens[:self.MAX_TOKENS]:
            self._audit_token(token, source_url, weak_secrets)

        self.logger.info("JWT module finished.")

    # ------------------------------------------------------------- جمع الرموز

    def _collect_tokens(self):
        """يجمع رموز JWT الظاهرة من HTML/JS وSet-Cookie (مع مصدر كل رمز)."""
        found = []
        seen_tokens = set()

        urls = [u for u in list(self.context.get_shared_data('urls_found', set()))
                if isinstance(u, str) and not u.split('?')[0].lower().endswith(
                    ('.css', '.png', '.jpg', '.svg', '.woff', '.woff2', '.ico'))][:self.MAX_PAGES]

        for url in urls:
            resp = self.context.make_request('get', url)
            if not got_response(resp) or not resp.text:
                continue
            for match in self._JWT_IN_TEXT.findall(resp.text):
                if match not in seen_tokens:
                    seen_tokens.add(match)
                    found.append((match, url))

            for value in (resp.cookies.values() if resp.cookies else []):
                for match in self._JWT_IN_TEXT.findall(str(value)):
                    if match not in seen_tokens:
                        seen_tokens.add(match)
                        found.append((match, url))

        return found

    # ------------------------------------------------------------ تدقيق رمز

    def _audit_token(self, token: str, source_url: str, weak_secrets):
        header, payload, signature = jwt_decode(token)
        if not header or not payload:
            return

        alg = str(header.get('alg', ''))
        token_display = f"{token[:24]}…({len(token)} chars)"

        # 1) سر ضعيف — تحقق محلي رياضي (لا طلبات إطلاقاً)
        if alg in ('HS256', 'HS384', 'HS512'):
            for secret in weak_secrets:
                try:
                    candidate = jwt_hmac_sign(header, payload, secret, alg)
                except ValueError:
                    continue
                if hmac.compare_digest(candidate.encode(), token.encode()):
                    self.context.add_vulnerability(
                        name="JWT Signed with Weak Secret (Confirmed)",
                        severity="Critical",
                        description=f"The token is signed with the guessable secret '{secret}' "
                                    "— anyone can forge arbitrary claims (admin/other users).",
                        cwe="CWE-321",
                        remediation="Use a high-entropy secret (≥256-bit) from a vault; rotate it; "
                                    "prefer RS256/ES256 with protected private keys.",
                        evidence={'url': source_url, 'token': token_display, 'alg': alg,
                                  'secret_used': secret,
                                  'proof_of_concept': f"HMAC({alg}) with '{secret}' reproduced the exact signature locally."},
                        confidence=1.0
                    )
                    break

        # 2) alg=none — إرسال رمز بلا توقيع ومقارنة الحالة بخط الأساس
        # Local signature analysis above remains available without network access.
        if alg.lower() != 'none':
            if not is_critical_route_active_test_allowed(source_url, getattr(self.context, "options", {})):
                return
            baseline = self.context.make_request('get', source_url)
            baseline_status = baseline.status_code if got_response(baseline) else None

            ghost = jwt_alg_none_token(header, payload)
            attacked = self.context.make_request('get', source_url,
                                                 headers={'Authorization': f'Bearer {ghost}'})
            attacked_status = attacked.status_code if got_response(attacked) else None

            # قبول واضح: نفس استجابة خط الأساس الناجحة مع رمز مزيّف
            if (baseline_status in (200, 301, 302) and attacked_status == baseline_status
                    and baseline_status is not None):
                self.context.add_vulnerability(
                    name="JWT alg=none Accepted (Forged Token)",
                    severity="Critical",
                    description="The endpoint accepted a re-issued unsigned token (alg=none) with the same "
                                "response as the legitimate one — signature verification is missing.",
                    cwe="CWE-347",
                    remediation="Pin expected algorithms server-side; reject 'none'; verify signature and "
                                "claims (exp/nbf/iss/aud) on every request.",
                    evidence={'url': source_url, 'original_token': token_display,
                              'forged_token': f"{ghost[:24]}…", 'alg': 'none',
                              'baseline_status': baseline_status, 'attacked_status': attacked_status,
                              'proof_of_concept': 'Unsigned token returned the same success status.'},
                    confidence=0.9
                )

        # 3) غياب exp
        if 'exp' not in payload:
            self.context.add_vulnerability(
                name="JWT Missing Expiration Claim",
                severity="Low",
                description="The token has no 'exp' claim — stolen tokens remain valid forever "
                            "(no natural revocation).",
                cwe="CWE-613",
                remediation="Always issue short-lived tokens with 'exp' (≤ 15 minutes for access tokens) "
                            "and rotate via refresh tokens.",
                evidence={'url': source_url, 'token': token_display,
                          'claims': list(payload.keys())[:10],
                          'proof_of_concept': "Decoded payload contains no 'exp' key."},
                confidence=0.8
            )
