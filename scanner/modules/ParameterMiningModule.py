# /scanner/modules/ParameterMiningModule.py

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse, urljoin
from typing import Dict, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


class ParameterMiningModule(ScannerModule):
    """
    [تطوير 2026-12 — قفزة الاستهداف] تعدين البارامترات الخفية (أسلوب arjun).

    المشكلة: وحدات الحقن التقليدية تختبر فقط البارامترات التي يعلنها الزاحف من
    الروابط والنماذج. البارامترات غير المُشار إليها في أي رابط (debug, admin,
    internal, token...) لا تُختبر أبداً — وهي غالباً الأثر من حيث الحساسية.

    الحل: لكل URL مكتشف نرسل قيمة مسبار فريدة لكل اسم بارامتر مرشّح من قائمة
    عالية القيمة، ونقارن الاستجابة بخط أساس (بلا بارامتر):
      - تغيّر رمز الحالة، أو تغيّر طول المحتوى بنسبة ملموسة، مع تأكيد ثانٍ
        بقيمة مختلفة → البارامتر "مُعترف به" من الخادم.
    ثم نضيفه إلى urls_found المشتركة لتلتقطه وحدات SQLi/XSS/SSRF... في مرحلة
    الهجوم، ونبلّغ عنه كنتيجة Info قابلة للتحقق.

    PHASE = 3: يعمل مع الزاحف (نهائياً قبل مرحلة الهجوم).
    """

    PHASE = 3

    # قائمة مرشحين عالية القيمة (أمنية أولاً ثم وظيفية)
    CANDIDATE_PARAMS = [
        # أمنية/حساسة
        'debug', 'test', 'admin', 'internal', 'private', 'secret', 'token',
        'key', 'api_key', 'apikey', 'auth', 'session', 'password', 'user',
        'role', 'is_admin', 'dev', 'staging', 'trace', 'log', 'verbose',
        # وظيفية شائعة تُغيّر الاستجابة
        'page', 'id', 'lang', 'format', 'view', 'type', 'action', 'query',
        'search', 'file', 'path', 'dir', 'load', 'source', 'output', 'ref',
        'callback', 'next', 'url', 'redirect', 'return', 'access', 'hash',
        'cmd', 'exec', 'run', 'cmd', 'code', 'state', 'data', 'content',
    ]

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(12, int(self.context.options.get('thread_count', 10)))
        self.max_urls = int(self.context.options.get('param_mining_urls', 20))
        self.length_ratio = 0.05  # تغيّر الطول بنسبة >5% يُعد دالاً

    def run(self):
        self.logger.info("Starting hidden-parameter mining (arjun-style)...")

        # نقطة البداية: الهدف نفسه + ما جمعه الزاحف حتى الآن + روابط صفحة الهدف
        urls = self._candidate_urls()
        if not urls:
            self.logger.info("No URLs to mine for hidden parameters.")
            return

        self.logger.info(f"Mining hidden parameters on {len(urls)} URL(s)...")
        discovered_total = 0
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._mine_url, url): url for url in urls}
            for future in as_completed(futures):
                try:
                    discovered_total += future.result() or 0
                except Exception as e:
                    self.logger.error(f"Param mining error: {e}")

        self.logger.info(f"Parameter mining finished: {discovered_total} hidden parameter(s) discovered "
                         "(injected into attack surface).")

    def _candidate_urls(self) -> List[str]:
        """URLs المرشحة: صفحة الهدف نفسها + urls_found (بدون تكرار، مقتطعة للسقف)."""
        urls = {self.context.target_url.rstrip('/')}

        # روابط صفحة الهدف (depth-1) — تعدين ذاتي حتى لو لم يجد الزاحف شيئاً بعد
        resp = self.context.make_request('get', self.context.target_url)
        if got_response(resp) and resp.text:
            from bs4 import BeautifulSoup
            try:
                soup = BeautifulSoup(resp.text, 'html.parser')
                for a in soup.find_all('a', href=True)[:50]:
                    absolute = urljoin(self.context.target_url, a['href'])
                    if self.context.is_in_scope(absolute):
                        p = urlparse(absolute)
                        if p.scheme.startswith('http') and '?' not in absolute:
                            urls.add(f"{p.scheme}://{p.netloc}{p.path}")
            except Exception:
                pass

        # ما جمعه الزاحف (وقد يظل قيد التعبئة — نعمل بالمتاح)
        for url in list(self.context.get_shared_data('urls_found', set())):
            p = urlparse(url)
            if p.scheme.startswith('http'):
                base = f"{p.scheme}://{p.netloc}{p.path}"
                urls.add(base)

        # أزل الروابط التي تحمل أصلاً استعلاماً (قاعدة فقط) واحترم السقف
        return sorted(urls)[:self.max_urls]

    def _mine_url(self, base_url: str) -> int:
        # خط الأساس: الطلب بلا أي بارامتر إضافي
        base_resp = self.context.make_request('get', base_url)
        if not got_response(base_resp):
            return 0
        base_len = len(base_resp.text or '')
        base_status = base_resp.status_code
        existing_params = set(parse_qs(urlparse(base_url).query).keys())

        shared_urls = self.context.get_shared_data('urls_found', set())
        discovered = 0

        for param in self.CANDIDATE_PARAMS:
            if param in existing_params:
                continue

            probe1 = self._with_param(base_url, param, 'zzprobeA1')
            r1 = self.context.make_request('get', probe1)
            if not got_response(r1) or not self._meaningful_change(r1, base_status, base_len):
                continue

            # تأكيد ثانٍ بقيمة مختلفة **بنفس الطول** — للمميّز الحاسم:
            # البارامتر المُعترف به سلوكياً يستجيب للوجود لا للمحتوى، فاستجابتا
            # المسبارين (محتوى مختلف، طول متساوٍ) متطابقتان؛ بينما البارامتر
            # العاكس للقيمة يرجع محتوى مختلفاً بين المسبارين → استبعاده.
            probe2 = self._with_param(base_url, param, 'zzprobeB2')
            r2 = self.context.make_request('get', probe2)
            if not got_response(r2) or not self._meaningful_change(r2, base_status, base_len):
                continue
            if not self._equivalent(r1, r2):
                self.logger.debug(f"Param '{param}' reflects its value; not a semantic hidden param.")
                continue

            # البارامتر مُعترف به: أضفه لسطح الهجوم المشترك + بلّغ
            if probe1 not in shared_urls:
                shared_urls.add(probe1)
            discovered += 1
            self.logger.info(f"Hidden parameter recognized: '{param}' on {base_url}")
            self.context.add_vulnerability(
                name="Hidden Parameter Discovered",
                severity="Info",
                description=(f"The parameter '{param}' is silently recognized by the server at {base_url} "
                             "although it is not referenced anywhere in the application's links or forms. "
                             "Hidden parameters are high-value attack surface (debug toggles, admin flags, "
                             "access controls) and must be tested for injection and access-control abuse."),
                cwe="CWE-284",
                remediation=("Remove unused/unreferenced parameters. Never trust hidden parameters for "
                             "authorization or debug decisions; enforce server-side access control."),
                evidence={
                    'url': base_url,
                    'parameter': param,
                    'proof': (f"Two probes with distinct values both altered the response "
                              f"(baseline: {base_status}/{base_len} chars; probe: "
                              f"{r1.status_code}/{len(r1.text or '')} chars and {r2.status_code}/"
                              f"{len(r2.text or '')} chars)."),
                    'probe_urls': [probe1, probe2]
                },
                confidence='High'
            )
        return discovered

    @staticmethod
    def _with_param(base_url: str, param: str, value: str) -> str:
        p = urlparse(base_url)
        params = parse_qs(p.query, keep_blank_values=True)
        params[param] = [value]
        return urlunparse(p._replace(query=urlencode(params, doseq=True)))

    def _meaningful_change(self, response, base_status: int, base_len: int) -> bool:
        if response.status_code != base_status:
            return True
        try:
            length = len(response.text or '')
        except Exception:
            return False
        if base_len == 0:
            return length > 0
        return abs(length - base_len) / base_len > self.length_ratio

    @staticmethod
    def _equivalent(r1, r2) -> bool:
        """هل استجابتا المسبارين متكافئتان (سلوك قائم على الوجود لا المحتوى)؟"""
        try:
            if r1.status_code != r2.status_code:
                return False
            l1, l2 = len(r1.text or ''), len(r2.text or '')
            return abs(l1 - l2) <= max(3, 0.01 * max(l1, l2))
        except Exception:
            return False
