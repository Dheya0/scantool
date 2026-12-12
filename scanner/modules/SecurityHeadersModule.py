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
        """Parse CSP directives independently; never infer framing from script/style sources."""
        csp_value = headers.get("content-security-policy", "")
        xfo_value = str(headers.get("x-frame-options", "") or "").strip()

        directives = {}
        for raw_directive in str(csp_value or "").split(";"):
            tokens = raw_directive.strip().split()
            if not tokens:
                continue
            directive_name = tokens[0].casefold()
            directives[directive_name] = [token.casefold() for token in tokens[1:]]

        if csp_value:
            self._mark("missing_csp", True, url)
        else:
            self._mark("missing_csp", False, url)

        # frame-ancestors is a separate directive. 'self' in default-src,
        # style-src, or script-src does not prevent framing.
        frame_sources = directives.get("frame-ancestors", [])
        has_strong_csp_framing = (
            "'none'" in frame_sources or "'self'" in frame_sources
        )

        # Inline script execution is controlled by script-src-elem, then
        # script-src, then default-src. unsafe-inline in style-src is unrelated.
        inline_sources = directives.get(
            "script-src-elem",
            directives.get("script-src", directives.get("default-src", [])),
        )
        eval_sources = directives.get(
            "script-src", directives.get("default-src", [])
        )
        has_nonce_or_hash = any(
            token.startswith("'nonce-")
            or token.startswith("'sha256-")
            or token.startswith("'sha384-")
            or token.startswith("'sha512-")
            for token in inline_sources
        )
        unsafe_inline = "'unsafe-inline'" in inline_sources and not has_nonce_or_hash
        unsafe_eval = "'unsafe-eval'" in eval_sources
        weak_directives = []
        if unsafe_inline:
            weak_directives.append("unsafe-inline")
        if unsafe_eval:
            weak_directives.append("unsafe-eval")

        if weak_directives:
            # Nonces are different on every response. Redact their values from
            # the identity key so a nonce-based policy is not reported once
            # per URL/response (the source of repeated CSP findings).
            stable_sources = sorted(
                "'nonce-{dynamic}'" if token.startswith("'nonce-") else token
                for token in inline_sources
            )
            stable_eval_sources = sorted(
                "'nonce-{dynamic}'" if token.startswith("'nonce-") else token
                for token in eval_sources
            )
            stable_policy_key = "|".join((
                ",".join(stable_sources),
                ",".join(stable_eval_sources),
                ",".join(weak_directives),
            ))
            if self._should_report(f"weak_csp_{stable_policy_key}"):
                self.context.add_vulnerability(
                    name="Weak Content-Security-Policy (Unsafe Script Directives)",
                    severity="Medium",
                    description=(
                        "The effective script policy permits "
                        + " and ".join(weak_directives)
                        + ", weakening protection against script injection."
                    ),
                    cwe="CWE-693",
                    remediation=(
                        "Remove unsafe script directives. Prefer per-response nonces "
                        "or hashes and a strict script-src policy."
                    ),
                    evidence={
                        "url": url,
                        "weak_script_directives": weak_directives,
                        "script_policy": stable_sources,
                    },
                )

        # A valid explicit anti-framing policy satisfies this control even if
        # the legacy X-Frame-Options header is absent.
        self._mark("missing_xfo", bool(xfo_value) or has_strong_csp_framing, url)
        if xfo_value and xfo_value.upper() not in {"DENY", "SAMEORIGIN"}:
            if self._should_report(f"weak_xfo_{xfo_value.casefold()}"):
                self.context.add_vulnerability(
                    name="Weak 'X-Frame-Options' Policy",
                    severity="Low",
                    description=(
                        "The X-Frame-Options header contains a weak or deprecated "
                        f"value: '{xfo_value}'."
                    ),
                    cwe="CWE-1021",
                    remediation="Use 'DENY' or 'SAMEORIGIN', or configure a strict CSP frame-ancestors directive.",
                    evidence={"url": url, "header_value": xfo_value},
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
