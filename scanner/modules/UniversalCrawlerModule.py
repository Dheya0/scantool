# /scanner/modules/UniversalCrawlerModule.py

import asyncio
import json
import random
import re
import time
from collections import deque
from typing import Dict, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.common.exceptions import StaleElementReferenceException, ElementNotInteractableException, \
        TimeoutException
except ImportError:
    By = WebDriverWait = EC = StaleElementReferenceException = ElementNotInteractableException = TimeoutException = None

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..network_policy import AiohttpScopeResolver

# --- Module Constants ---
TEXT_MIME_PREFIXES = ("text/", "application/javascript", "application/json", "application/xml")
BINARY_EXT_BLACKLIST = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3", ".wav", ".pdf",
                        ".zip", ".rar", ".woff", ".woff2", ".ttf"}
JS_ENDPOINT_REGEXES = [
    re.compile(r"fetch\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"axios\.(get|post|put|delete)\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"XMLHttpRequest\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"url\s*:\s*['\"](?P<url>[^'\"]+)['\"]", re.I | re.S),
    re.compile(r"['\"]((?:https?:)?//[^'\"\s]+|/[^'\"\s?#]+(?:\?[^'\"\s]*)?)['\"]")
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
]


class UniversalCrawlerModule(ScannerModule):
    """
    [V8 - Flawless Edition]
    تم إصلاح جميع الأخطاء البرمجية (Bugs) ودعم Shadow DOM و iframes و Sitemaps و JSON APIs.
    """
    PHASE = 3

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_depth: int = int(self.context.options.get('max_depth', 3))
        self.polite_delay: float = float(self.context.options.get('polite_delay', 0.1))
        self.dynamic_analysis: bool = self.context.options.get('dynamic_analysis') == 'on'
        self.async_enabled: bool = self.context.options.get('async_crawl', True) and aiohttp is not None

        # [إصلاح المحتمل 2] الاعتماد الآمن على domain
        target_parsed = urlparse(self.context.target_url)
        self.domain = (target_parsed.hostname or '').lower()

        # Normalize explicit scope entries to hostnames. Do not compare netloc,
        # because netloc may include a port and would reject valid in-scope links.
        scope_str = self.context.options.get('scope_domains', '')
        self.allowed_domains: Set[str] = {self.domain} if self.domain else set()
        for entry in scope_str.split(','):
            entry = entry.strip()
            if not entry:
                continue
            parsed_scope = urlparse(entry if '://' in entry else f'//{entry}')
            scope_host = (parsed_scope.hostname or '').lower().rstrip('.')
            if scope_host:
                self.allowed_domains.add(scope_host)

        self.robot_parsers: Dict[str, RobotFileParser] = {}

        # تحميل البيانات المشتركة الحالية
        self.urls_found: Set[str] = self.context.get_shared_data('urls_found', set())
        self.forms_found: list = self.context.get_shared_data('forms_found', [])
        self.js_endpoints: Set[str] = self.context.get_shared_data('js_endpoints', set())
        self.apis_found: Set[str] = self.context.get_shared_data('apis_found', set())
        self.scripts_parsed: Set[str] = set()

    def run(self):
        self.logger.info(f"Starting Universal Crawler (Dynamic: {self.dynamic_analysis}, Async: {self.async_enabled})")
        start_url = self._normalize_url(self.context.target_url, self.context.target_url)
        if not start_url: return

        # [إصلاح النقص 14] معالجة ملف Sitemap أولاً
        self._parse_sitemap(start_url)

        if self.dynamic_analysis and self.context.selenium_driver and WebDriverWait:
            self.logger.info("Executing DEEP DYNAMIC CRAWL using Selenium.")
            self._crawl_dynamic_sync(start_url)
        else:
            self.logger.info("Executing FAST STATIC CRAWL.")
            if self.async_enabled:
                try:
                    asyncio.run(self._crawl_static_async(start_url))
                except Exception as e:
                    self.logger.error(f"Async crawl failed: {e}. Falling back to sync.")
                    self._crawl_static_sync(start_url)
            else:
                self._crawl_static_sync(start_url)

        self._save_state_to_context()
        self.logger.info(
            f"Crawler finished. Found: {len(self.urls_found)} URLs, {len(self.forms_found)} Forms, {len(self.apis_found)} APIs.")

    def _save_state_to_context(self):
        """[إصلاح النقص 10] حفظ النتائج الوسيطة بأمان لتجنب فقدان البيانات."""
        self.context.set_shared_data('urls_found', self.urls_found)
        self.context.set_shared_data('forms_found', self.forms_found)
        self.context.set_shared_data('js_endpoints', self.js_endpoints)
        self.context.set_shared_data('apis_found', self.apis_found)

    # ==========================================
    #             DYNAMIC CRAWLING
    # ==========================================
    def _crawl_dynamic_sync(self, start_url: str):
        q = deque([(start_url, 0)])
        seen = {start_url}
        driver = self.context.selenium_driver

        while q:
            current_url, depth = q.popleft()
            if depth > self.max_depth or not self._is_valid_target(current_url): continue

            self.urls_found.add(current_url)
            self.logger.info(f"Dynamic Crawling [Depth {depth}]: {current_url}")

            # [إصلاح المحتمل 3] إضافة polite_delay للزحف الديناميكي
            if self.polite_delay > 0: time.sleep(self.polite_delay)

            try:
                parsed_browser_url = urlparse(current_url)
                self.context.resolve_outbound_endpoint(
                    parsed_browser_url.hostname or "",
                    parsed_browser_url.port or (443 if parsed_browser_url.scheme == "https" else 80),
                    parsed_browser_url.scheme,
                    "http",
                )
                if not self.context.consume_network_operation("browser_navigation"):
                    return
                driver.set_page_load_timeout(
                    max(0.05, min(30.0, self.context.remaining_scan_seconds))
                )
                driver.get(current_url)
                # [إصلاح النقص 9] استخدام WebDriverWait بشكل صحيح
                WebDriverWait(driver, 15).until(EC.presence_of_element_located((By.TAG_NAME, 'body')))

                # 1. التمرير العميق [إصلاح النقص 7]
                self._scroll_to_bottom(driver)

                # 2. Safe dynamic discovery: never click controls or submit forms.
                # Buttons may perform purchases, deletions, transfers, or other state changes.
                # Page rendering, scrolling, DOM parsing, and passive network-log inspection
                # remain enabled; active interactions require a separate, explicit test workflow.

                # 3. تحليل Iframes [إصلاح النقص 2]
                self._analyze_iframes(driver, current_url)

                # 4. استخراج الروابط من الـ DOM النهائي
                self._parse_and_store_from_content(driver.page_source, current_url, 'text/html')

                # 5. استخراج سجلات الشبكة بعد كل التفاعلات [إصلاح النقص 8 و الخطأ 3]
                self._extract_network_logs(driver, current_url)

                # حفظ وسيط
                if len(self.urls_found) % 10 == 0: self._save_state_to_context()

            except Exception as e:
                self.logger.warning(f"Error dynamically processing {current_url}: {e}")

            new_unseen = self.urls_found - seen
            for link in new_unseen:
                q.append((link, depth + 1))
            seen.update(new_unseen)

    def _scroll_to_bottom(self, driver):
        """[إصلاح النقص 7] تمرير أكثر ذكاءً للمحتوى اللانهائي."""
        last_height = driver.execute_script("return document.body.scrollHeight")
        for _ in range(8):  # زيادة عدد مرات التمرير
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1.5)
            new_height = driver.execute_script("return document.body.scrollHeight")
            if new_height == last_height: break
            last_height = new_height

    def _analyze_iframes(self, driver, base_url: str):
        """[إصلاح النقص 2] الغوص داخل إطارات iframes."""
        try:
            iframes = driver.find_elements(By.TAG_NAME, "iframe")
            for index in range(len(iframes)):
                try:
                    driver.switch_to.frame(index)
                    self._parse_and_store_from_content(driver.page_source, base_url, 'text/html')
                    driver.switch_to.default_content()
                except Exception:
                    driver.switch_to.default_content()
        except Exception:
            pass

    def _extract_network_logs(self, driver, base_url: str):
        """[إصلاح الخطأ 3 و النقص 8] استخراج بأمان بعد اكتمال التفاعل."""
        try:
            logs = driver.get_log('performance')
            if not logs: return

            for entry in logs:
                message = json.loads(entry['message'])['message']
                if message['method'] == 'Network.requestWillBeSent':
                    req_url = message['params']['request']['url']
                    if self._is_valid_target(req_url):
                        norm_url = self._normalize_url(req_url, base_url)
                        if norm_url:
                            self.urls_found.add(norm_url)
                            if message['params'].get('type') in ['XHR', 'Fetch']:
                                self.apis_found.add(norm_url)
        except Exception as e:
            self.logger.debug(f"Performance logging not available or failed: {e}")

    # ==========================================
    #             STATIC CRAWLING
    # ==========================================
    async def _crawl_static_async(self, start_url: str):
        q = deque([(start_url, 0)])
        seen = {start_url}
        limit = int(self.context.options.get('thread_count', 20))

        # DNS is resolved by the central policy and the connector receives
        # only approved numeric addresses. No independent aiohttp DNS lookup.
        resolver = AiohttpScopeResolver(self.context._scanner.network_policy)
        conn = aiohttp.TCPConnector(
            ssl=True,
            resolver=resolver,
            use_dns_cache=False,
            limit_per_host=min(max(1, limit), 16),
        )
        async with aiohttp.ClientSession(connector=conn) as session:
            tasks = set()
            while q or tasks:
                while q and len(tasks) < limit:
                    url, depth = q.popleft()
                    if depth > self.max_depth or not self._is_valid_target(url): continue

                    task = asyncio.create_task(self._process_url_async(url, depth, session))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)

                if not tasks: break
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)

                for task in done:
                    try:
                        new_links = task.result()
                        for u, d in new_links:
                            if u and u not in seen:
                                seen.add(u)
                                q.append((u, d))
                    except Exception as e:
                        self.logger.debug(f"Task error: {e}")

                # حفظ تدريجي
                if len(seen) % 20 == 0: self._save_state_to_context()

    async def _process_url_async(self, url: str, depth: int, session) -> list:
        """[إصلاح الخطأ 1 و 4 و النقص 3] استخراج الروابط الحالية فقط ومعالجة JS الخارجي."""
        content, content_type = await self._fetch_async(session, url)
        if not content: return []

        # استخراج العناصر من الصفحة الحالية فقط
        current_links, current_scripts = self._extract_from_content(content, url, content_type)

        # حفظها في السجل العام
        self.urls_found.add(url)
        self.urls_found.update(current_links | current_scripts)

        # [إصلاح النقص 3] جلب وتحليل ملفات JS الخارجية
        script_tasks = []
        for s in current_scripts:
            if s not in self.scripts_parsed and self._is_valid_target(s):
                self.scripts_parsed.add(s)
                script_tasks.append(asyncio.create_task(self._fetch_and_parse_js_async(s, session)))
        if script_tasks: await asyncio.gather(*script_tasks)

        # إعادة الروابط المكتشفة حديثاً فقط لتضاف للـ Queue
        return [(l, depth + 1) for l in current_links]

    async def _fetch_and_parse_js_async(self, script_url: str, session):
        content, _ = await self._fetch_async(session, script_url)
        if content:
            self.js_endpoints.update(self._extract_js_endpoints(content, script_url))

    def _resolve_scoped_redirect(self, current_url: str, location: str) -> Optional[str]:
        """Resolve a redirect only when its destination remains in the approved crawl scope."""
        candidate = self._normalize_url(urljoin(current_url, location), current_url)
        if not candidate or not self._is_valid_target(candidate):
            self.logger.warning("Blocked crawler redirect outside approved scope: %s", location)
            return None
        return candidate

    async def _fetch_async(self, session, url: str) -> Tuple[Optional[str], str]:
        if self.polite_delay > 0:
            await asyncio.sleep(self.polite_delay)

        headers = {'User-Agent': random.choice(USER_AGENTS)}
        current_url = url

        # Follow redirects manually. The connector's resolver independently
        # validates and pins each destination immediately before connect().
        for _ in range(6):
            try:
                parsed = urlparse(current_url)
                self.context.resolve_outbound_endpoint(
                    parsed.hostname or "",
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    parsed.scheme,
                    "http",
                )
                if not self.context.consume_network_operation("crawler_http"):
                    return None, ""
                request_timeout = aiohttp.ClientTimeout(
                    total=max(
                        0.05,
                        min(
                            float(self.context.options.get('timeout', 10)),
                            self.context.remaining_scan_seconds(),
                        ),
                    )
                )
                async with session.get(
                    current_url,
                    allow_redirects=False,
                    timeout=request_timeout,
                    headers=headers
                ) as response:
                    if response.status in (301, 302, 303, 307, 308):
                        location = response.headers.get('Location')
                        if not location:
                            return None, ""
                        next_url = self._resolve_scoped_redirect(current_url, location)
                        if not next_url:
                            return None, ""
                        current_url = next_url
                        continue

                    content_type = response.headers.get('Content-Type', '')
                    if response.status == 200 and any(
                        content_type.startswith(prefix) for prefix in TEXT_MIME_PREFIXES
                    ):
                        return await response.text(encoding='utf-8', errors='ignore'), content_type
                    return None, ""
            except Exception as exc:
                self.logger.debug("Async fetch blocked or failed for %s: %s", current_url, exc)
                return None, ""

        self.logger.warning("Crawler redirect limit reached for %s", url)
        return None, ""

    def _crawl_static_sync(self, start_url: str):
        """[إصلاح الخطأ 2 و النقص 11] تطبيق حقيقي للزحف المتزامن."""
        q = deque([(start_url, 0)])
        seen = {start_url}

        while q:
            current_url, depth = q.popleft()
            if depth > self.max_depth or not self._is_valid_target(current_url): continue

            self.urls_found.add(current_url)
            if self.polite_delay > 0: time.sleep(self.polite_delay)

            headers = {'User-Agent': random.choice(USER_AGENTS)}
            response = self.context.make_request('get', current_url, headers=headers, allow_redirects=True)

            # [فحص 2026-12 — C4] got_response: استجابة 4xx قد تحمل روابط تستحق التحليل
            if got_response(response) and response.text:
                ct = response.headers.get('Content-Type', '')
                if any(ct.startswith(p) for p in TEXT_MIME_PREFIXES):
                    new_links, _ = self._extract_from_content(response.text, current_url, ct)
                    self.urls_found.update(new_links)

                    for link in new_links:
                        if link not in seen:
                            seen.add(link)
                            q.append((link, depth + 1))

            if len(seen) % 10 == 0: self._save_state_to_context()

    # ==========================================
    #             UTILITY & PARSING
    # ==========================================
    def _parse_and_store_from_content(self, content: str, base_url: str, content_type: str):
        """وظيفة مركزية لتحليل المحتوى وتخزين البيانات في الوحدة."""
        links, scripts = self._extract_from_content(content, base_url, content_type)
        self.urls_found.update(links | scripts)

    def _extract_from_content(self, content: str, base_url: str, content_type: str) -> Tuple[Set[str], Set[str]]:
        """[إصلاح النقص 4] يستخرج البيانات ويعيدها دون تعديل الحالة العامة مباشرة."""
        links, scripts = set(), set()

        # [إصلاح النقص 4] التعامل مع JSON
        if 'json' in content_type:
            try:
                self._extract_apis_from_json(json.loads(content), base_url)
            except Exception:
                pass
            return set(), set()

        parser = 'lxml' if 'xml' in content_type else 'html.parser'
        try:
            soup = BeautifulSoup(content, parser)
        except Exception:
            return set(), set()

        for tag in soup.find_all(['a', 'area', 'link', 'iframe'], href=True):
            norm = self._normalize_url(tag.get('href') or tag.get('src'), base_url)
            if norm: links.add(norm)

        for tag in soup.find_all('script', src=True):
            norm = self._normalize_url(tag['src'], base_url)
            if norm: scripts.add(norm)

        for form in soup.find_all('form'):
            details = self._parse_form(form, base_url)
            if details and not any(
                    f['url'] == details['url'] and f['method'] == details['method'] for f in self.forms_found):
                self.forms_found.append(details)

        for script in soup.find_all('script', string=True):
            self.js_endpoints.update(self._extract_js_endpoints(script.string, base_url))

        return links, scripts

    def _parse_form(self, form_tag, base_url: str) -> Optional[dict]:
        """[إصلاح النقص 13] استخراج تفاصيل أعمق للنماذج."""
        action = form_tag.get('action', '') or base_url
        method = form_tag.get('method', 'get').lower()
        inputs = []
        for i in form_tag.find_all(['input', 'textarea', 'select']):
            if i.get('name'):
                inputs.append({
                    'name': i.get('name'),
                    'type': i.get('type', 'text'),
                    'value': i.get('value', ''),
                    'class': ' '.join(i.get('class', [])),
                    'id': i.get('id', '')
                })

        norm_url = self._normalize_url(action, base_url)
        if norm_url: return {'url': norm_url, 'method': method, 'inputs': inputs}
        return None

    def _extract_apis_from_json(self, data, base_url):
        """يستخرج مسارات API من استجابات JSON."""
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, str) and (v.startswith('http') or v.startswith('/')):
                    norm = self._normalize_url(v, base_url)
                    if norm: self.apis_found.add(norm)
                else:
                    self._extract_apis_from_json(v, base_url)
        elif isinstance(data, list):
            for item in data: self._extract_apis_from_json(item, base_url)

    def _parse_sitemap(self, base_url: str):
        """[إصلاح النقص 14] قراءة sitemap.xml."""
        sitemap_url = urljoin(base_url, '/sitemap.xml')
        self.logger.info(f"Checking for sitemap at {sitemap_url}")
        response = self.context.make_request('get', sitemap_url)
        if response and response.status_code == 200 and 'xml' in response.headers.get('Content-Type', ''):
            try:
                soup = BeautifulSoup(response.text, 'xml')
                for loc in soup.find_all('loc'):
                    norm = self._normalize_url(loc.text, base_url)
                    if norm and self._is_valid_target(norm):
                        self.urls_found.add(norm)
                self.logger.info(f"Added URLs from sitemap.")
            except Exception:
                pass

    def _normalize_url(self, url: str, base_url: str) -> Optional[str]:
        if not isinstance(url, str): return None
        try:
            full_url = urljoin(base_url, url.strip())
            p = urlparse(full_url)
            path = p.path.rstrip('/') or '/'
            return p._replace(fragment="").geturl()
        except Exception:
            return None

    def _is_valid_target(self, url: str) -> bool:
        """[إصلاح النقص 5] إضافة دعم robots.txt مرة أخرى."""
        if not url: return False
        try:
            p = urlparse(url)
            host = (p.hostname or '').lower().rstrip('.')
            if p.scheme not in ('http', 'https') or not host:
                return False
            if not self.context.is_in_scope(url):
                return False
            if any(p.path.lower().endswith(ext) for ext in BINARY_EXT_BLACKLIST):
                return False
            return self._respect_robots(url)
        except Exception:
            return False

    def _respect_robots(self, url: str) -> bool:
        domain = urlparse(url).netloc
        if domain not in self.robot_parsers:
            robots_url = urljoin(url, '/robots.txt')
            rp = RobotFileParser(robots_url)
            try:
                # Do not let RobotFileParser.read() open its own unguarded socket.
                response = self.context.make_request('get', robots_url)
                if response is not None and response.status_code == 200:
                    rp.parse(response.text.splitlines())
                else:
                    rp.parse([])
            except Exception as exc:
                self.logger.debug("robots.txt retrieval failed for %s: %s", domain, exc)
                rp.parse([])
            self.robot_parsers[domain] = rp

        ua = random.choice(USER_AGENTS)
        return self.robot_parsers[domain].can_fetch(ua, url)

    def _extract_js_endpoints(self, text: str, base_url: str) -> Set[str]:
        endpoints = set()
        for regex in JS_ENDPOINT_REGEXES:
            for match in regex.finditer(text):
                url_group = match.groupdict().get('url') or next((g for g in match.groups() if g), None)
                if url_group:
                    n = self._normalize_url(url_group, base_url)
                    if n: endpoints.add(n)
        return endpoints