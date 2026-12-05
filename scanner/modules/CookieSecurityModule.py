# /scanner/modules/CookieSecurityModule.py

from urllib.parse import urlparse
from typing import Set
from datetime import datetime, timedelta

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class CookieSecurityModule(ScannerModule):
    """
    [V4 - The Ultimate Passive Edition]
    - إضافة فحص للنطاق (Domain) لمنع الكوكيز واسعة النطاق بشكل خطير.
    - إضافة فحص لتاريخ الانتهاء (Expires/Max-Age) للكشف عن الكوكيز الدائمة.
    - منطق الكشف تم تنقيحه ليكون أكثر دقة وصرامة.
    """
    IS_PASSIVE = True

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.checked_cookies: Set[str] = set()

    def analyze_response(self, response):
        """يتم استدعاء هذه الدالة من قبل المحرك الرئيسي لكل استجابة HTTP."""
        if response is None or not response.cookies:  # [فحص C4] الكوكيز في ردود 4xx/5xx تُحلَّل أيضاً
            return

        is_https = urlparse(response.url).scheme == 'https'

        for cookie in response.cookies:
            cookie_key = f"{cookie.name}|{cookie.domain}|{cookie.path}"
            if cookie_key in self.checked_cookies:
                continue
            self.checked_cookies.add(cookie_key)

            self.logger.debug(f"Passively analyzing cookie: '{cookie.name}'")

            self._check_secure_flag(cookie, is_https)
            self._check_httponly_flag(cookie)
            self._check_samesite_attribute(cookie)
            self._check_cookie_prefix(cookie)
            self._check_cookie_size(cookie)
            # [إضافة 1] الفحوصات المتقدمة الجديدة
            self._check_domain_scope(cookie)
            self._check_expiration(cookie)

    def _check_secure_flag(self, cookie, is_https):
        if not cookie.secure:
            severity = "High" if is_https else "Medium"
            description = (
                f"The cookie '{cookie.name}' is missing the 'Secure' flag. Since it was set over an HTTPS connection, "
                "it must be restricted to secure channels to prevent interception."
            ) if is_https else (
                f"The cookie '{cookie.name}' is missing the 'Secure' flag, allowing it to be sent over unencrypted HTTP."
            )

            self.context.add_vulnerability(
                name="Cookie Without Secure Flag",
                severity=severity, description=description, cwe="CWE-614",
                remediation="Ensure all cookies containing sensitive data are set with the 'Secure' flag.",
                evidence={'cookie_name': cookie.name, 'domain': cookie.domain}
            )

    def _cookie_flags(self, cookie) -> dict:
        """
        [فحص 2026-12 — نتيجة C12] أعلام الكوكي بمفاتيح مُوحَّدة الأحرف: requests يخزن
        'HttpOnly' بينما كان الفحص يبحث عن 'httponly' — كوكي محمي كان يُبلَّغ وهمياً.
        """
        return {str(k).lower(): v for k, v in getattr(cookie, '_rest', {}).items()}

    def _check_httponly_flag(self, cookie):
        """
        ملاحظة: مكتبة `requests` لا تعرض خاصية `httponly` بشكل مباشر.
        نعتمد على الخاصية الداخلية `_rest`، وهو حل عملي ولكنه غير موثق رسمياً.
        """
        if 'httponly' not in self._cookie_flags(cookie):
            self.context.add_vulnerability(
                name="Cookie Lacks HttpOnly Flag",
                severity="Medium",
                description=f"The cookie '{cookie.name}' lacks the 'HttpOnly' flag, allowing it to be accessed by client-side scripts (XSS).",
                cwe="CWE-1004",
                remediation="Set the 'HttpOnly' flag for all non-JavaScript cookies to prevent session hijacking.",
                evidence={'cookie_name': cookie.name, 'domain': cookie.domain}
            )

    def _check_samesite_attribute(self, cookie):
        samesite_policy = self._cookie_flags(cookie).get('samesite', None)

        if samesite_policy is None:
            self.context.add_vulnerability(
                name="Cookie Missing SameSite Attribute",
                severity="Medium",
                description=f"The cookie '{cookie.name}' is missing the 'SameSite' attribute, weakening CSRF protections.",
                cwe="CWE-1275",
                remediation="Explicitly set the 'SameSite' attribute to 'Strict' or 'Lax' for all cookies.",
                evidence={'cookie_name': cookie.name, 'domain': cookie.domain}
            )
        elif samesite_policy.lower() == 'none' and not cookie.secure:
            self.context.add_vulnerability(
                name="Insecure SameSite=None without Secure",
                severity="High",
                description=f"The cookie '{cookie.name}' has 'SameSite=None' but is missing the 'Secure' flag. Modern browsers will reject this cookie.",
                cwe="CWE-1275",
                remediation="Cookies with 'SameSite=None' must also have the 'Secure' attribute.",
                evidence={'cookie_name': cookie.name, 'policy': samesite_policy}
            )

    def _check_cookie_prefix(self, cookie):
        if cookie.name.startswith('__Host-') and (not cookie.secure or cookie.path != '/' or cookie.domain is not None):
            self.context.add_vulnerability(
                name="Incorrect '__Host-' Cookie Prefix Usage",
                severity="Medium",
                description=f"The cookie '{cookie.name}' uses the '__Host-' prefix but violates its requirements (must be Secure, Path=/, no Domain).",
                cwe="CWE-1004",
                remediation="Ensure cookies with the '__Host-' prefix are set with 'Secure', have 'Path=/', and no 'Domain' attribute.",
                evidence={'cookie_name': cookie.name}
            )
        elif cookie.name.startswith('__Secure-') and not cookie.secure:
            self.context.add_vulnerability(
                name="Incorrect '__Secure-' Cookie Prefix Usage",
                severity="Medium",
                description=f"The cookie '{cookie.name}' uses the '__Secure-' prefix but is not set with the 'Secure' flag.",
                cwe="CWE-1004",
                remediation="Ensure cookies with the '__Secure-' prefix are set with the 'Secure' flag.",
                evidence={'cookie_name': cookie.name}
            )

    def _check_cookie_size(self, cookie):
        size_bytes = len(cookie.name.encode('utf-8')) + len(cookie.value.encode('utf-8'))
        if size_bytes > 2048:
            self.context.add_vulnerability(
                name="Excessively Large Cookie",
                severity="Low",
                description=f"The cookie '{cookie.name}' is very large ({size_bytes} bytes), which can impact performance.",
                cwe="CWE-1390",
                remediation="Avoid storing large amounts of data in cookies. Use server-side sessions.",
                evidence={'cookie_name': cookie.name, 'cookie_size_bytes': size_bytes}
            )

    def _check_domain_scope(self, cookie):
        """[إضافة 1] يتحقق مما إذا كان نطاق الكوكي واسعًا بشكل خطير."""
        if not cookie.domain:
            return

        # إذا كان النطاق يبدأ بنقطة (مثل .example.com)، فهو ينطبق على جميع النطاقات الفرعية
        if cookie.domain.startswith('.'):
            # نقارنه بنطاق الهدف الأصلي
            target_domain_parts = self.context.domain.split('.')
            cookie_domain_parts = cookie.domain.strip('.').split('.')

            # إذا كان نطاق الكوكي هو نطاق عام (Top-Level Domain) أو أوسع من النطاق المستهدف، فهذا خطير
            if len(cookie_domain_parts) < len(target_domain_parts):
                self.context.add_vulnerability(
                    name="Overly Broad Cookie Domain",
                    severity="Medium",
                    description=f"The cookie '{cookie.name}' is scoped to a parent domain ('{cookie.domain}'), making it accessible to potentially less trusted subdomains.",
                    cwe="CWE-565",  # Inadequate Scoping of Cookies
                    remediation="Scope cookies as narrowly as possible. Avoid setting cookies on parent domains unless explicitly required for cross-subdomain functionality.",
                    evidence={'cookie_name': cookie.name, 'domain': cookie.domain}
                )

    def _check_expiration(self, cookie):
        """[إضافة 1] يتحقق من وجود تاريخ انتهاء معقول."""
        # cookie.expires هو timestamp أو None إذا كان session cookie
        if cookie.expires is None:
            # هذا كوكي جلسة (Session Cookie)، وهو آمن بشكل عام
            return

        # إذا كان هناك تاريخ انتهاء، نحسب المدة
        # نحول الـ timestamp إلى datetime
        expires_dt = datetime.fromtimestamp(cookie.expires)
        now_dt = datetime.now()

        # إذا كان تاريخ الانتهاء بعيداً جداً في المستقبل (أكثر من سنة)
        if expires_dt > (now_dt + timedelta(days=365)):
            self.context.add_vulnerability(
                name="Persistent Cookie with Long Expiration",
                severity="Low",
                description=f"The cookie '{cookie.name}' has a very long expiration date (expires on {expires_dt.strftime('%Y-%m-%d')}). This increases the time window for an attacker to steal and reuse the cookie.",
                cwe="CWE-613",  # Insufficient Session Expiration
                remediation="Set a reasonable expiration time for persistent cookies, especially for session tokens. For highly sensitive sessions, use session cookies (which expire when the browser is closed).",
                evidence={'cookie_name': cookie.name, 'expiration_date': expires_dt.isoformat()}
            )