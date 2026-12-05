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
        url = form['url']
        method = form['method'].upper()
        inputs = form.get('inputs', [])

        # 1. فحص وجود Token داخل مدخلات النموذج
        has_token = False
        for inp in inputs:
            name = inp.get('name', '')
            input_type = inp.get('type', '').lower()

            if name and self.csrf_token_names.search(name):
                # إذا كان حقلاً مخفياً يحمل اسماً مشابهاً للتوكن، فهذه حماية جيدة
                has_token = True
                break

        # 2. إذا لم يكن هناك توكن، فهذه نقطة ضعف محتملة
        if not has_token:
            # فلترة النماذج البسيطة جداً أو النماذج التي تبدو كنموذج بحث متقدم يستخدم POST خطأً
            # إذا كان النموذج يحتوي على حقل كلمة مرور، فهو حرج جداً ويجب حمايته
            has_password = any(inp.get('type', '').lower() == 'password' for inp in inputs)

            severity = "High" if has_password else "Medium"
            description = (
                f"A state-changing {method} form at '{url}' does not appear to include an Anti-CSRF token "
                f"in its hidden fields. This may allow attackers to forge requests on behalf of an authenticated user."
            )

            # نحن نعتمد أيضاً على CookieSecurityModule. إذا كانت الكوكيز تستخدم SameSite=Strict/Lax
            # فهذا يخفف من خطر CSRF الحديث، لكن التوكن يظل طبقة دفاع (Defense-in-depth) ضرورية للـ POST.

            self.context.add_vulnerability(
                name="Potential Cross-Site Request Forgery (CSRF) via Form",
                severity=severity,
                description=description,
                cwe="CWE-352",
                remediation="Implement unpredictable Anti-CSRF tokens for all state-changing requests. Additionally, ensure session cookies use the 'SameSite=Lax' or 'Strict' attribute.",
                evidence={
                    'vulnerable_url': url,
                    'form_method': method,
                    'detected_inputs': [inp.get('name') for inp in inputs if inp.get('name')]
                }
            )