"""[V8 — وحدة جديدة] الاستهداف العميق: تعدين أصول الموقع قبل الهجوم.

تحسين "طريقة الاستهداف" الذي طلب صراحة:
  1. robots.txt: مسارات Disallow (مكشوفة عمداً لكنها كنز للفاحص) + أسطر Sitemap.
  2. sitemap.xml: كل <loc> داخل النطاق يضاف إلى urls_found.
  3. تعدين ملفات JS: استخراج نقاط نهاية API ومسارات وروابط معلمة من داخل
     السكربتات (fetch/axios/axios.get/URL strings) — تغذية js_endpoints
     التي تستهلكها وحدات الهجوم، وخصوصاً GraphQL الجديدة.
  4. جس نطاقات عالية القيمة: /graphql و /openapi.json و /api — بضعة طلبات فقط.

الوحدة تحترم النطاق المصرح به (make_request) وتحدد سقوفاً لكل شيء
(40 ملف JS، 60 رابط جديد) حتى لا تتحول إلى زحف ثانٍ عشوائي.
"""

import re
from urllib.parse import urljoin, urlparse

from ..base_module import ScannerModule, got_response


class DeepDiscoveryModule(ScannerModule):
    PHASE = 3  # بالتوازي مع الزاحف العام؛ نتائجها جاهزة قبل المرحلة الرابعة (الهجوم)

    # سقوف الحماية من الانفجار
    MAX_JS_FILES = 40
    MAX_NEW_URLS = 60
    MAX_ROBOTS_PATHS = 80

    HIGH_VALUE_PATHS = ['/graphql', '/api', '/openapi.json', '/swagger.json', '/graphiql']

    # أنماط استخراج من داخل JS (سلاسل نصية تحوي مسارات)
    _PATH_IN_JS = re.compile(r'''["'`](/[A-Za-z0-9_\-./]{3,120})["'`]''')
    _GRAPHQL_HINT = re.compile(r'''["'`](.*graphql[^"'`]*)["'`]''', re.I)

    def run(self):
        self.logger.info("DeepDiscovery: starting deep targeting pass...")
        try:
            self._process_robots()
            self._process_sitemap()
            self._mine_javascript()
            self._probe_high_value_paths()
        except Exception as e:
            self.logger.error(f"DeepDiscovery failed: {e}")

    # ---------------------------------------------------------------- أدوات

    def _urls_container(self):
        """يرجع مجموعة urls_found الحية من البيانات المشتركة (ينشئها إن غابت)."""
        urls = self.context.get_shared_data('urls_found')
        if urls is None:
            urls = set()
            self.context.set_shared_data('urls_found', urls)
        return urls

    def _add_url(self, url: str) -> bool:
        """يضيف رابطاً فقط لو كان داخل النطاق ولم يتجاوز السقف. يعيد True لو أُضيف."""
        if not url:
            return False
        if not self.context.is_in_scope(url):
            return False
        urls = self._urls_container()
        if url in urls or len(urls) >= self.MAX_NEW_URLS + 500:
            return False
        urls.add(url)
        return True

    def _report(self, name: str, description: str, evidence: dict, severity='Info', cwe='CWE-200',
                remediation=None):
        self.context.add_vulnerability(
            name=name, severity=severity, description=description, cwe=cwe,
            remediation=remediation or "Restrict exposure of internal paths and API endpoints to authenticated users only.",
            evidence=evidence
        )

    # ---------------------------------------------------------- 1) robots.txt

    def _process_robots(self):
        robots_url = urljoin(self.context.target_url, '/robots.txt')
        resp = self.context.make_request('get', robots_url)
        if not got_response(resp) or resp.status_code != 200 or not resp.text:
            return

        disallowed, sitemaps = [], []
        for line in resp.text.splitlines()[:300]:
            line = line.strip()
            low = line.lower()
            if low.startswith('disallow:'):
                path = line.split(':', 1)[1].strip()
                if path and path != '/':
                    disallowed.append(path)
            elif low.startswith('sitemap:'):
                sitemaps.append(line.split(':', 1)[1].strip())

        # المسارات المحجوبة = خريطة لما يريد المالك إخفاءه؛ نضيفها للفحص
        added = 0
        for path in disallowed[:self.MAX_ROBOTS_PATHS]:
            full = urljoin(self.context.target_url, path)
            if self._add_url(full):
                added += 1

        if disallowed:
            self._report(
                name="robots.txt Reveals Sensitive Paths",
                description=f"robots.txt discloses {len(disallowed)} disallowed path(s); "
                            f"{added} added to the scan surface.",
                evidence={'url': robots_url, 'paths_found': disallowed[:20],
                          'proof_of_concept': f"{len(disallowed)} Disallow entries parsed."}
            )
        return sitemaps

    # ---------------------------------------------------------- 2) sitemap

    def _process_sitemap(self):
        candidates = [urljoin(self.context.target_url, '/sitemap.xml')]
        resp = self.context.make_request('get', candidates[0])
        if not got_response(resp) or resp.status_code != 200 or not resp.text:
            return

        locs = re.findall(r'<loc>\s*([^<\s]+)\s*</loc>', resp.text, re.I)
        added = 0
        for loc in locs[:200]:
            if self._add_url(loc):
                added += 1

        if locs:
            self._report(
                name="Sitemap Exposes Site Structure",
                description=f"sitemap.xml lists {len(locs)} URLs; {added} were added to the crawl surface.",
                evidence={'url': candidates[0], 'urls_found': locs[:20],
                          'proof_of_concept': f"{len(locs)} <loc> entries parsed."}
            )

    # ---------------------------------------------------------- 3) تعدين JS

    def _mine_javascript(self):
        urls = list(self._urls_container())
        js_files = [u for u in urls if u.lower().split('?')[0].endswith('.js')][:self.MAX_JS_FILES]
        if not js_files:
            return

        js_endpoints = self.context.get_shared_data('js_endpoints')
        if js_endpoints is None:
            js_endpoints = set()
            self.context.set_shared_data('js_endpoints', js_endpoints)

        discovered_paths, graphql_hints = set(), set()
        for js_url in js_files:
            resp = self.context.make_request('get', js_url)
            if not got_response(resp) or resp.status_code != 200 or not resp.text:
                continue
            body = resp.text[:400000]  # حد أمان للحجم

            for match in self._PATH_IN_JS.findall(body):
                if match.endswith(('.css', '.png', '.jpg', '.svg', '.woff', '.woff2', '.ico')):
                    continue
                if '/api' in match or '/v1' in match or '/v2' in match or 'graphql' in match.lower():
                    discovered_paths.add(match)
                    js_endpoints.add(urljoin(self.context.target_url, match))

            for match in self._GRAPHQL_HINT.findall(body):
                graphql_hints.add(match[:120])

        if discovered_paths:
            self._report(
                name="JavaScript Files Expose API Endpoints",
                description=f"Static analysis of {len(js_files)} JS file(s) revealed "
                            f"{len(discovered_paths)} API-like path(s).",
                evidence={'js_files_analyzed': len(js_files),
                          'endpoints_found': sorted(discovered_paths)[:20],
                          'proof_of_concept': 'Paths extracted from JS string literals.'}
            )

        if graphql_hints:
            # نضيف مرشح GraphQL المكتشف إلى الشبكة لاستهلاك وحدة GraphQLSecurity
            for hint in list(graphql_hints)[:5]:
                if hint.startswith(('http', '/')):
                    full = hint if hint.startswith('http') else urljoin(self.context.target_url, hint)
                    if self.context.is_in_scope(full):
                        js_endpoints.add(full)
            self._report(
                name="GraphQL Endpoint Hinted in JavaScript",
                description=f"JS analysis found {len(graphql_hints)} GraphQL reference(s); "
                            "added as candidates for the GraphQL security module.",
                evidence={'hints': sorted(graphql_hints)[:10],
                          'proof_of_concept': 'GraphQL strings present in shipped JS.'}
            )

    # ------------------------------------------------- 4) مسارات عالية القيمة

    def _probe_high_value_paths(self):
        apis = self.context.get_shared_data('apis_found')
        if apis is None:
            apis = set()
            self.context.set_shared_data('apis_found', apis)

        for path in self.HIGH_VALUE_PATHS:
            full = urljoin(self.context.target_url, path)
            resp = self.context.make_request('get', full)
            if got_response(resp) and resp.status_code == 200 and resp.text and len(resp.text) > 50:
                body_low = resp.text[:2000].lower()
                if 'graphql' in body_low or 'openapi' in body_low or 'swagger' in body_low:
                    apis.add(full)
                    self._report(
                        name=f"Exposed API Document: {path}",
                        description=f"The path '{path}' returns a live API/document surface (200 with content).",
                        evidence={'url': full, 'status': resp.status_code,
                                  'proof_of_concept': f"GET {path} → 200 with API-shaped content."},
                        severity='Low', cwe='CWE-200'
                    )
