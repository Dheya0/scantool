# /scanner/modules/CSRFModule.py

import re
from urllib.parse import urlparse
from ..base_module import ScannerModule
from ..scan_context import ScanContext


class CSRFModule(ScannerModule):
    """
    [V1 - Initial]
    يكتشف احتمالية وجود ثغرات تزوير الطلبات عبر المواقع (CSRF).
    - يركز على طلبات تغيير الحالة (POST/PUT/DELETE).
    - يبحث عن توكنز الحماية الشائعة (Anti-CSRF Tokens) في النماذج المكتشفة.
    - يبلغ إذا كان النموذج يستقبل مدخلات ولا يحتوي على حماية واضحة.
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        # أسماء شائعة جداً لتوكنز CSRF في أطر العمل المختلفة
        self.csrf_token_names = re.compile(
            r'csrf_token|_csrf|csrf-token|authenticity_token|__RequestVerificationToken|xsrf', re.I)

    def run(self):
        self.logger.info("Starting Cross-Site Request Forgery (CSRF) module...")

        forms = self.context.get_shared_data('forms_found', [])
        if not forms:
            self.logger.info("No forms found to test for CSRF.")
            return

        # التركيز فقط على الطلبات التي تغير الحالة (ليس GET)
        state_changing_forms = [f for f in forms if f['method'].lower() in ['post', 'put', 'delete', 'patch']]
        self.logger.info(f"Analyzing {len(state_changing_forms)} state-changing forms for Anti-CSRF protections...")

        for form in state_changing_forms:
            self._analyze_form_for_csrf(form)

        self.logger.info("CSRF module finished.")

    def _analyze_form_for_csrf(self, form: dict):
        """Static CSRF surface assessment; report candidates rather than unverified vulnerabilities."""
        url = str(form.get("url", ""))
        method = str(form.get("method", "GET")).upper()
        inputs = form.get("inputs", []) or []
        headers = form.get("headers", {}) or {}
        response_headers = form.get("response_headers", {}) or {}
        content_type = str(
            form.get("content_type")
            or headers.get("Content-Type")
            or headers.get("content-type")
            or ""
        ).lower()

        token_sources = []
        for inp in inputs:
            name = str(inp.get("name", "") or "")
            if name and self.csrf_token_names.search(name):
                token_sources.append("form_field")
        for header_name in headers:
            if self.csrf_token_names.search(str(header_name)):
                token_sources.append("request_header")
        for token_name in form.get("meta_token_names", []) or []:
            if self.csrf_token_names.search(str(token_name)):
                token_sources.append("meta_token")
        if token_sources:
            return

        authorization_header = any(
            str(name).casefold() == "authorization"
            for name in headers
        )
        cookie_auth_hint = bool(
            form.get("cookie_authenticated")
            or form.get("session_cookie_present")
            or any(str(name).casefold() == "cookie" for name in headers)
        )

        cookie_records = form.get("cookies", []) or []
        if not cookie_records:
            cookie_records = self.context.get_shared_data("cookies_found", []) or []
        same_site_values = []
        for cookie in cookie_records:
            if not isinstance(cookie, dict):
                continue
            cookie_name = str(cookie.get("name", "")).lower()
            cookie_attrs = cookie.get("attributes", {}) or {}
            same_site = cookie.get("sameSite") or cookie.get("samesite")
            if isinstance(cookie_attrs, dict):
                same_site = same_site or cookie_attrs.get("SameSite") or cookie_attrs.get("samesite")
            if same_site:
                same_site_values.append({
                    "cookie_name": cookie_name,
                    "same_site": str(same_site),
                })

        strict_same_site = any(
            item["same_site"].casefold() in {"strict", "lax"}
            for item in same_site_values
        )

        # This is only an input/form inventory. Absence of an obvious token does
        # not prove exploitability: SameSite, Origin checks, custom headers, and
        # client-side authorization may change the threat model.
        risk_signals = []
        if cookie_auth_hint:
            risk_signals.append("cookie_authentication_indicated")
        if authorization_header:
            risk_signals.append("authorization_header_present")
        if "application/json" in content_type:
            risk_signals.append("json_content_type_may_require_preflight")
        if strict_same_site:
            risk_signals.append("same_site_lax_or_strict_cookie_observed")
        if not cookie_auth_hint:
            risk_signals.append("cookie_authentication_not_established")

        self.context.add_vulnerability(
            name="CSRF Protection Review Candidate",
            severity="Info",
            description=(
                f"The discovered {method} form at '{url}' does not expose an obvious anti-CSRF token "
                "in its captured fields or headers. This is a review candidate only; the scanner has "
                "not established cookie-based authentication, browser cross-site reachability, or absence "
                "of server-side Origin/Referer validation."
            ),
            cwe="CWE-352",
            remediation=(
                "For cookie-authenticated state changes, use unpredictable anti-CSRF tokens or a "
                "well-designed Origin/Referer validation strategy. Configure session cookies with "
                "appropriate SameSite attributes and verify behavior in a controlled browser test."
            ),
            evidence={
                "vulnerable_url": url,
                "form_method": method,
                "detected_inputs": [
                    str(inp.get("name"))
                    for inp in inputs
                    if isinstance(inp, dict) and inp.get("name")
                ],
                "cookie_authentication_indicated": cookie_auth_hint,
                "authorization_header_present": authorization_header,
                "content_type": content_type,
                "same_site_cookie_signals": same_site_values[:12],
                "risk_signals": risk_signals,
                "csrf_token_found": False,
                "origin_validation_tested": False,
                "cross_site_request_sent": False,
                "candidate_only": True,
            },
            confidence=0.35 if not cookie_auth_hint or strict_same_site else 0.50,
        )

