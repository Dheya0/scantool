# /scanner/modules/SecurityHeadersModule.py

import threading
from typing import Dict, Set

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class SecurityHeadersModule(ScannerModule):
    """
    [النسخة النهائية V4 - المراقب السلبي الذكي]
    تراقب رؤوس HTTP الأمنية من جميع الردود في الخلفية.
    - خالية من إرسال الطلبات (Zero Overhead).
    - تتجنب النتائج الإيجابية الخاطئة (يفهم التداخل بين CSP و X-Frame-Options).
    - يبلغ عن الهيدرات المفقودة أو الضعيفة مرة واحدة فقط لتقليل الضجيج.
    - (تم نقل فحص HSTS إلى HttpsModule لتجميع أخطاء النقل الآمن).
    - [فحص 2026-12] قرار "مفقود" يُتخذ في finalize بعد رؤية كل الاستجابات: إذا كان الرأس
      حاضراً في الصفحات الطبيعية وغائباً في صفحات أخطاء مولّدة تلقائياً فقط، تُبلَّغ
      "عدم اتساق" منخفضة الخطورة بدل "مفقود".
    """
    IS_PASSIVE = True  # مراقب سلبي طوال فترة الفحص

    # key -> (name, severity, description, cwe, remediation, short label)
    MISSING_SPECS = {
        'missing_xcto': ("Missing 'X-Content-Type-Options' Header", "Low",
                         "The 'X-Content-Type-Options' header is missing. This exposes the site to MIME-sniffing attacks.",
                         "CWE-693", "Set the 'X-Content-Type-Options' header to 'nosniff' for all responses.",
                         "X-Content-Type-Options"),
        'missing_csp': ("Missing Content-Security-Policy (CSP) Header", "Low",
                        "The Content-Security-Policy (CSP) header is missing, which is a critical defense against XSS.",
                        "CWE-693", "Implement a strong Content Security Policy. Start with a strict policy like 'default-src 'self''.",
                        "Content-Security-Policy"),
        'missing_xfo': ("Missing Anti-Clickjacking Header (X-Frame-Options / CSP)", "Medium",
                        "Neither 'X-Frame-Options' nor CSP 'frame-ancestors' is set. The site can be embedded in a malicious iframe (Clickjacking).",
                        "CWE-1021", "Set 'X-Frame-Options' to 'DENY' or 'SAMEORIGIN', OR use the CSP 'frame-ancestors' directive.",
                        "Anti-Clickjacking (X-Frame-Options / frame-ancestors)"),
        'missing_referrer_policy': ("Missing Referrer-Policy Header", "Low",
                                    "Without a Referrer-Policy, the full URL may be sent to external sites, potentially leaking sensitive query parameters.",
                                    "CWE-200", "Set a Referrer-Policy. A good default is 'strict-origin-when-cross-origin'.",
                                    "Referrer-Policy"),
    }

    def __init__(self, context: ScanContext):
        super().__init__(context)

        # لتتبع ما تم الإبلاغ عنه لمنع التكرار (مثال: أبلغنا عن غياب CSP مرة واحدة، لا نبلغ مجدداً)
        self.reported_issues: Set[str] = set()
        self.coverage: Dict[str, list] = {}  # key -> [استجابات يحملها, استجابات يغيب فيها, مثال url]
        self._data_lock = threading.Lock()

    def analyze_response(self, response):
        """[مراقب سلبي] يحلل هيدرز كل استجابة HTTP."""
        if response is None:
            return

        # التركيز على الصفحات النصية (HTML/JSON) وتخطي الصور والملفات الثابتة
        content_type = response.headers.get('Content-Type', '').lower()
        if not any(t in content_type for t in ['text/html', 'application/json', 'text/xml']):
            return

        # تحويل المفاتيح لحروف صغيرة لسهولة البحث
        headers_lower = {k.lower(): v for k, v in response.headers.items()}
        url = response.url

        self._check_x_content_type_options(headers_lower, url)
        self._check_csp_and_frame_options(headers_lower, url)  # مدمجة لمنع التنبيهات الكاذبة
        self._check_referrer_policy(headers_lower, url)

    def finalize(self):
        """يستدعيها المحرك بعد اكتمال الفحص: قرار نهائي لكل رأس بناءً على كل الاستجابات المرصودة."""
        with self._data_lock:
            items = list(self.coverage.items())
        for key, (present, absent, url) in items:
            spec = self.MISSING_SPECS.get(key)
            if not spec or absent == 0:
                continue
            name, severity, description, cwe, remediation, short = spec
            if present == 0:
                self.context.add_vulnerability(name=name, severity=severity, description=description, cwe=cwe,
                                              remediation=remediation, evidence={'checked_url': url})
            else:
                self.context.add_vulnerability(
                    name=f"Inconsistent Security Header: {short}",
                    severity="Low",
                    description=f"The header is set on {present} response(s) but missing on {absent} other(s) "
                                f"(e.g. auto-generated error pages).",
                    cwe=cwe,
                    remediation=remediation,
                    evidence={'checked_url': url, 'present_on': present, 'missing_on': absent}
                )

    def _should_report(self, issue_key: str) -> bool:
        """يتحقق مما إذا كان قد تم الإبلاغ عن المشكلة من قبل بشكل آمن للتزامن."""
        with self._data_lock:
            if issue_key in self.reported_issues:
                return False
            self.reported_issues.add(issue_key)
            return True

    def _mark(self, issue_key: str, present: bool, url: str):
        """يسجّل حضور/غياب الرأس في هذه الاستجابة (القرار يؤجل إلى finalize)."""
        with self._data_lock:
            counts = self.coverage.setdefault(issue_key, [0, 0, None])
            counts[0 if present else 1] += 1
            if not present and counts[2] is None:
                counts[2] = url

    def _check_x_content_type_options(self, headers: Dict[str, str], url: str):
        header_name = 'x-content-type-options'
        header_value = headers.get(header_name, '')

        if not header_value:
            self._mark('missing_xcto', False, url)
        else:
            self._mark('missing_xcto', True, url)
            if header_value.lower() != 'nosniff':
                if self._should_report(f'weak_xcto_{header_value}'):
                    self.context.add_vulnerability(
                        name="Weak 'X-Content-Type-Options' Policy",
                        severity="Low",
                        description=f"The header is set to an invalid value: '{header_value}'. The only secure value is 'nosniff'.",
                        cwe="CWE-693",
                        remediation="Correct the value to be exactly 'nosniff'.",
                        evidence={'url': url, 'header_value': header_value}
                    )

    def _check_csp_and_frame_options(self, headers: Dict[str, str], url: str):
        """
        [إصلاح المنطق] يفحص CSP و X-Frame-Options معاً لفهم السياق ومنع التنبيهات الكاذبة.
        """
        csp_value = headers.get('content-security-policy', '')
        xfo_value = headers.get('x-frame-options', '')

        # 1. تحليل CSP
        has_strong_csp_framing = False

        if csp_value:
            self._mark('missing_csp', True, url)
            csp_lower = csp_value.lower()
            if 'frame-ancestors' in csp_lower and "'none'" in csp_lower or "'self'" in csp_lower:
                has_strong_csp_framing = True

            if "'unsafe-inline'" in csp_lower or "'unsafe-eval'" in csp_lower:
                # نبلغ عن السياسات الضعيفة، ولكن نتأكد أننا نبلغ عنها مرة واحدة لكل سياسة مختلفة
                if self._should_report(f'weak_csp_{csp_value}'):
                    self.context.add_vulnerability(
                        name="Weak Content-Security-Policy (Unsafe Directives)",
                        severity="Medium",
                        description="The CSP contains 'unsafe-inline' or 'unsafe-eval', which significantly weakens XSS protection.",
                        cwe="CWE-693",
                        remediation="Refactor code to avoid inline scripts and eval(). Implement a nonce-based or hash-based CSP.",
                        evidence={'url': url, 'policy': csp_value}
                    )
        else:
            self._mark('missing_csp', False, url)

        # 2. تحليل X-Frame-Options بناءً على نتائج CSP
        self._mark('missing_xfo', bool(xfo_value) or has_strong_csp_framing, url)
        if xfo_value and xfo_value.upper() not in ['DENY', 'SAMEORIGIN']:
            if self._should_report(f'weak_xfo_{xfo_value}'):
                self.context.add_vulnerability(
                    name="Weak 'X-Frame-Options' Policy",
                    severity="Low",
                    description=f"The X-Frame-Options header contains a weak or deprecated value: '{xfo_value}'.",
                    cwe="CWE-1021",
                    remediation="Use 'DENY' or 'SAMEORIGIN'.",
                    evidence={'url': url, 'header_value': xfo_value}
                )

    def _check_referrer_policy(self, headers: Dict[str, str], url: str):
        header_name = 'referrer-policy'
        header_value = headers.get(header_name, '')

        if not header_value:
            self._mark('missing_referrer_policy', False, url)
        else:
            self._mark('missing_referrer_policy', True, url)
            if header_value.lower() == 'unsafe-url':
                if self._should_report('weak_referrer_policy'):
                    self.context.add_vulnerability(
                        name="Weak Referrer-Policy ('unsafe-url')",
                        severity="Low",
                        description="The policy is set to 'unsafe-url', which leaks the full URL to any origin (even HTTP), exposing sensitive data.",
                        cwe="CWE-200",
                        remediation="Change the policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
                        evidence={'url': url, 'header_value': header_value}
                    )
