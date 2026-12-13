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
from urllib.parse import urljoin, urlparse, urlsplit

from ..base_module import ScannerModule, got_response
from ..discovery_intelligence import (
    MAX_JAVASCRIPT_BYTES,
    analyse_javascript,
    discover_sitemaps,
    record_javascript_analysis,
)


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
            declared_sitemaps = self._process_robots()
            self._process_sitemap(declared_sitemaps)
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

    def _safe_url(self, url: str, base_url: str | None = None):
        normalizer = getattr(self.context, "normalize_discovery_url", None)
        if callable(normalizer):
            return normalizer(url, base_url or self.context.target_url)
        try:
            candidate = urljoin(base_url or self.context.target_url, str(url or ""))
            return candidate if self.context.is_in_scope(candidate) else None
        except Exception:
            return None

    def _add_url(self, url: str) -> bool:
        """Add only sanitized, syntactically in-scope discovery candidates."""
        safe_url = self._safe_url(url)
        if not safe_url:
            return False
        urls = self._urls_container()
        if safe_url in urls or len(urls) >= self.MAX_NEW_URLS + 500:
            return False
        urls.add(safe_url)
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
        for line in resp.text.splitlines()[:500]:
            line = line.strip()
            low = line.casefold()
            if low.startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    disallowed.append(path)
            elif low.startswith("sitemap:"):
                raw_sitemap = line.split(":", 1)[1].strip()
                safe_sitemap = self._safe_url(raw_sitemap, self.context.target_url)
                if safe_sitemap:
                    sitemaps.append(safe_sitemap)

        # robots paths are inventory candidates only; they are not findings.
        for path in disallowed[:self.MAX_ROBOTS_PATHS]:
            self._add_url(urljoin(self.context.target_url, path))

        safe_paths = []
        for path in disallowed[:self.MAX_ROBOTS_PATHS]:
            safe_url = self._safe_url(urljoin(self.context.target_url, path))
            if safe_url:
                safe_paths.append(urlparse(safe_url).path)
        self.context.set_shared_data("robots_discovered_paths", sorted(set(safe_paths))[:80])
        self.context.set_shared_data("robots_sitemap_urls", sorted(set(sitemaps))[:100])
        return sorted(set(sitemaps))[:100]

    # ---------------------------------------------------------- 2) sitemap

    def _process_sitemap(self, declared_sitemaps=None):
        """Walk the default and robots-declared sitemap index/urlset hierarchy."""
        return discover_sitemaps(
            self.context,
            declared_sitemaps=declared_sitemaps or [],
            logger=self.logger,
        )

    # ---------------------------------------------------------- 3) تعدين JS

    def _mine_javascript(self):
        """Use the same bounded JavaScript parser as the universal crawler."""
        assets = self.context.get_shared_data("asset_references", set()) or set()
        urls = self._urls_container()
        candidates = set(urls)
        candidates.update(assets if isinstance(assets, (set, list, tuple)) else ())
        js_files = sorted(
            url for url in candidates
            if isinstance(url, str)
            and urlsplit(url).path.casefold().endswith((".js", ".mjs", ".cjs"))
        )[:self.MAX_JS_FILES]
        if not js_files:
            return

        inventory = self.context.get_shared_data("javascript_asset_inventory", {})
        if not isinstance(inventory, dict):
            inventory = {}
        page_relationships = self.context.get_shared_data("page_script_relationships", [])
        pages_by_script = {}
        if isinstance(page_relationships, list):
            for relation in page_relationships:
                if not isinstance(relation, dict):
                    continue
                script_url = relation.get("script_url")
                page_url = relation.get("page_url")
                if script_url and page_url:
                    pages_by_script.setdefault(script_url, set()).add(page_url)

        discovered = 0
        analyzed = 0
        js_endpoints = self.context.get_shared_data("js_endpoints")
        if js_endpoints is None:
            js_endpoints = set()

        for js_url in js_files:
            if any(
                isinstance(record, dict)
                and record.get("script_url") == js_url
                and record.get("script_kind") == "external"
                and record.get("content_sha256")
                for record in inventory.values()
            ):
                continue
            response = self.context.make_request("get", js_url, timeout=8)
            if not got_response(response) or int(getattr(response, "status_code", 0) or 0) != 200:
                continue
            body = str(getattr(response, "text", "") or "")
            if not body or len(body.encode("utf-8", "replace")) > MAX_JAVASCRIPT_BYTES:
                continue

            source_pages = sorted(pages_by_script.get(js_url, set()))[:100]
            if not source_pages:
                source_pages = [self.context.target_url]
            analysis = analyse_javascript(body, js_url, source_pages[0], self.context)
            if not analysis:
                continue
            analysis["pages"] = source_pages
            record_javascript_analysis(self.context, analysis)
            for endpoint in analysis.get("endpoints", []):
                if isinstance(endpoint, dict) and endpoint.get("url"):
                    js_endpoints.add(endpoint["url"])
                    discovered += 1
            analyzed += 1

        self.context.set_shared_data("js_endpoints", js_endpoints)
        self.context.set_shared_data("javascript_analysis_summary", {
            "scripts_analyzed_by_deep_discovery": analyzed,
            "api_candidates_extracted": discovered,
            "parser": "shared_discovery_intelligence_v1",
        })
        self.logger.info(
            "DeepDiscovery analyzed %d JS assets and merged %d API candidates.",
            analyzed, discovered,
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
                    safe_full = self._safe_url(full)
                    if safe_full:
                        apis.add(safe_full)
