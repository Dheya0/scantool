"""[V8 — وحدة جديدة] تسميم الذاكرة المؤقتة وخداعها (Web Cache Poisoning/Deception).

الفحص بمرحلتين صادقتين:
  1. انعكاس رؤوس غير مُفتاحية (Unkeyed): نرسل قيمة عشوائية فريدة في رؤوس
     مثل X-Forwarded-Host؛ إن انعكست القيمة في الاستجابة (والمحتوى قابل
     للتخزين) فهذا تسميم محتمل لكل من يشارك نفس المفتاح.
  2. خداع ذاكرة الويب (WCD): عند توفر جلسة مصادقة (تسجيل دخول آلي)، نطلب
     مساراً حساساً بلاحقة ملف ثابت (/style.css)؛ إذا أعاد الخادم محتوى
     الصفحة المحمية نفسها مع رؤوس تخزين — فهناك خطر تخزين بيانات حساسة
     للعموم في الـ CDN.

قائمة الرؤوس واللواحق تُقرأ من payloads.json → فئة "cache_poisoning".
"""

import uuid
from urllib.parse import urlparse

from ..base_module import ScannerModule, got_response
from ..safe_assessment import is_safe_assessment


class CachePoisoningModule(ScannerModule):
    PHASE = 4

    MAX_URLS = 6
    MAX_CACHEABLE = 3
    CACHEABLE_HEADERS = ('age', 'x-cache', 'x-cache-status', 'x-varnish', 'cf-cache-status', 'x-drupal-cache')

    def run(self):
        self.logger.info("CachePoisoning module: starting...")
        if is_safe_assessment(self.context.options):
            self._inventory_cache_review_surface()
            return

        cp_payloads = self.context.payloads.get('cache_poisoning', [])
        unkeyed_headers = [p.get('value') for p in cp_payloads if p.get('type') == 'unkeyed-header' and p.get('value')]
        wcd_suffixes = [p.get('value') for p in cp_payloads if p.get('type') == 'wcd-suffix' and p.get('value')]
        if not unkeyed_headers and not wcd_suffixes:
            self.logger.warning("CachePoisoning: no payloads found. Skipping.")
            return

        urls = [u for u in list(self.context.get_shared_data('urls_found', set()))
                if isinstance(u, str) and not u.split('?')[0].lower().endswith(
                    ('.css', '.png', '.jpg', '.svg', '.woff', '.woff2', '.ico', '.js'))][:self.MAX_URLS]

        cacheable_checked = 0
        for url in urls:
            baseline = self.context.make_request('get', url)
            if not got_response(baseline) or baseline.status_code != 200:
                continue

            if not self._is_cacheable(baseline):
                continue  # لا تخزين = لا تسميم

            cacheable_checked += 1
            self._test_unkeyed_reflection(url, baseline, unkeyed_headers)
            if cacheable_checked >= self.MAX_CACHEABLE:
                break

        # خداع الذاكرة يحتاج جلسة مصادقة (تسجيل دخول آلي)
        if wcd_suffixes and self.context.options.get('cookies'):
            self._test_web_cache_deception(urls[:3], wcd_suffixes)

        self.logger.info("CachePoisoning module finished.")


    def _inventory_cache_review_surface(self):
        """Inventory cache-related routes without injecting headers or polluting shared caches."""
        urls = [
            url for url in (self.context.get_shared_data("urls_found", set()) or set())
            if isinstance(url, str)
            and not url.lower().split("?", 1)[0].endswith(
                (".css", ".png", ".jpg", ".svg", ".woff", ".woff2", ".ico", ".js")
            )
        ][:self.MAX_URLS]
        self.context.set_shared_data("cache_review_candidates", [
            {"url": url, "candidate_only": True, "cache_probe_sent": False}
            for url in urls
        ])
        self.logger.info(
            "Non-destructive cache inventory completed: %s route(s); no cache-affecting probes sent.",
            len(urls),
        )

    # ----------------------------------------------------------------- مساعدات

    def _is_cacheable(self, response) -> bool:
        """هل الاستجابة قابلة للتخزين في ذاكرة مشتركة (CDN/بروكسي)؟"""
        headers = response.headers or {}
        cc = str(headers.get('Cache-Control', '')).lower()
        if 'no-store' in cc:
            return False
        if 'private' in cc:
            # RFC 9111 §5.2.2.7: ذاكرة مشتركة لا يجوز لها تخزين هذه الاستجابة،
            # فاعتبارها قابلة للتخزين يفبرك وصولاً للتسميم/الخداع غير موجود.
            return False
        if 'no-cache' in cc and 'max-age=0' in cc:
            return False
        if 'public' in cc or 'max-age' in cc:
            return True
        for h in self.CACHEABLE_HEADERS:
            if h in headers:
                return True
        return False

    def _full_text(self, response) -> str:
        try:
            return response.text or ''
        except Exception:
            return ''

    # ------------------------------------------------------- 1) رؤوس غير مفتاحية

    def _test_unkeyed_reflection(self, url: str, baseline, unkeyed_headers):
        baseline_text = self._full_text(baseline)
        for header_name in unkeyed_headers[:6]:
            nonce = f"cache-poison-{uuid.uuid4().hex[:10]}.example"
            response = self.context.make_request('get', url, headers={header_name: nonce})
            if not got_response(response):
                continue

            # البحث عن القيمة العشوائية في نص الاستجابة أو رؤوسها (وليس في الأساس)
            reflected = nonce in self._full_text(response) or any(
                nonce in str(v) for v in (response.headers or {}).values())
            if reflected and nonce not in baseline_text:
                self.context.add_vulnerability(
                    name="Unkeyed Header Reflection — Cache Poisoning Potential",
                    severity="High",
                    description=f"The value of '{header_name}' is reflected into the response of a "
                                "cacheable page. An attacker can poison every visitor sharing the cache key.",
                    cwe="CWE-79",
                    remediation="Never reflect unkeyed request headers into responses; strip X-Forwarded-* "
                                "headers at the edge; key the cache on the full normalized request.",
                    evidence={'url': url, 'header': header_name, 'injected_value': nonce,
                              'reflected': True,
                              'proof_of_concept': f"GET {url} with {header_name}: {nonce} → value reflected."},
                    confidence=0.85
                )
                return  # دليل واحد يكفي لهذه الصفحة

    # ------------------------------------------------------- 2) خداع الذاكرة

    def _test_web_cache_deception(self, urls, suffixes):
        import difflib

        for url in urls[:3]:
            baseline = self.context.make_request('get', url)
            if not got_response(baseline) or baseline.status_code != 200:
                continue
            base_text = self._full_text(baseline)
            if len(base_text) < 200:
                continue

            for raw_suffix in suffixes[:2]:
                suffix = raw_suffix if raw_suffix.startswith('/') else '/' + raw_suffix
                ghost_url = url.rstrip('/') + suffix
                response = self.context.make_request('get', ghost_url)
                if not got_response(response) or response.status_code != 200:
                    continue
                if not self._is_cacheable(response):
                    continue

                similarity = difflib.SequenceMatcher(
                    None, base_text[:3000], self._full_text(response)[:3000]).ratio()
                if similarity > 0.6:
                    self.context.add_vulnerability(
                        name="Potential Web Cache Deception",
                        severity="Medium",
                        description=f"Requesting the authenticated page with a static suffix ('{suffix}') "
                                    f"returned the protected content (similarity {similarity:.0%}) with "
                                    "cacheable headers — the CDN may store it publicly.",
                        cwe="CWE-524",
                        remediation="Configure the cache to store only whitelisted static extensions from "
                                    "safe paths; serve authenticated routes with 'Cache-Control: private, no-store'.",
                        evidence={'url': ghost_url, 'original_url': url,
                                  'similarity': round(similarity, 2), 'suffix': suffix,
                                  'proof_of_concept': f"Protected page content served at {ghost_url}."},
                        confidence=0.6
                    )
                    break  # دليل واحد يكفي لهذه الصفحة
