# /scanner/modules/FingerprintModule.py

import re
from typing import Dict, Any, Set
import threading

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class FingerprintModule(ScannerModule):
    """
    [النسخة النهائية V3 - المراقب السلبي]
    وحدة بصمات سلبية (Passive) تكتشف تقنيات الويب من كل استجابة تمر عبر المحرك.
    - لم تعد ترسل طلباتها الخاصة، مما يجعلها أكثر كفاءة.
    - تكتشف (CMS, Frameworks, Servers, Languages, JS Libraries).
    - تحدث السياق المشترك بالتقنيات المكتشفة بشكل آمن.
    """
    IS_PASSIVE = True  # علامة للمحرك لاستدعاء analyze_response

    def __init__(self, context: ScanContext):
        super().__init__(context)

        # قاعدة بيانات بصمات مركزية
        self.fingerprints = {
            'headers': {
                'Server': {
                    'nginx': {'webserver': 'Nginx'}, 'apache': {'webserver': 'Apache'},
                    'iis': {'webserver': 'IIS', 'os_type': 'windows'}, 'litespeed': {'webserver': 'LiteSpeed'},
                },
                'X-Powered-By': {
                    'php': {'language': 'PHP'}, 'asp.net': {'framework': 'ASP.NET'},
                    'express': {'framework': 'Express.js'}, 'next.js': {'framework': 'Next.js'},
                    'java': {'language': 'Java'}
                },
                'X-Generator': {
                    'wordpress': {'cms': 'WordPress'}, 'joomla': {'cms': 'Joomla'}, 'drupal': {'cms': 'Drupal'},
                },
                'X-AspNet-Version': {'framework': 'ASP.NET'},
            },
            'cookies': {
                'phpsessid': {'language': 'PHP'}, 'jsessionid': {'language': 'Java'},
                'csrftoken': {'framework': 'Django'}, 'laravel_session': {'framework': 'Laravel'},
                'ci_session': {'framework': 'CodeIgniter'}, 'wordpress_': {'cms': 'WordPress'},
            },
            'html_content': {
                re.compile(r'content="WordPress (\d+\.\d+[^"]*)"', re.I): {'cms': 'WordPress'},
                re.compile(r'/wp-content/|/wp-includes/', re.I): {'cms': 'WordPress'},
                re.compile(r'content="Joomla! ([^"]*)"', re.I): {'cms': 'Joomla'},
                re.compile(r'content="Drupal (\d+)"', re.I): {'cms': 'Drupal'},
                re.compile(r'<div id="root">|<div data-reactroot', re.I): {'js_library': 'React'},
                re.compile(r'<div id="app"|<div data-v-', re.I): {'js_library': 'Vue.js'},
                re.compile(r'ng-app|ng-version', re.I): {'js_library': 'Angular'},
                re.compile(r'__NEXT_DATA__', re.I): {'framework': 'Next.js'}
            }
        }

        # متغيرات لحفظ الحالة ومنع الفحص المتكرر لنفس الأشياء
        self.checked_headers_for_version = False
        self._data_lock = threading.Lock()  # لحماية الكتابة إلى السياق

    def analyze_response(self, response):
        """يتم استدعاء هذه الدالة من قبل المحرك الرئيسي لكل استجابة HTTP."""
        if response is None:  # [فحص C4] ردود 4xx/5xx تحمل بصمات أيضاً
            return

        newly_found_techs: Dict[str, Any] = {}

        # 1. تحليل الرؤوس (Headers)
        self._analyze_headers(response.headers, newly_found_techs)

        # 2. تحليل الكوكيز (من كائن response.cookies)
        self._analyze_cookies(response.cookies, newly_found_techs)

        # 3. تحليل محتوى HTML
        # تحقق من أن المحتوى نصي قبل تحليله
        content_type = response.headers.get('Content-Type', '').lower()
        if response.text and any(t in content_type for t in ['html', 'javascript', 'json']):
            self._analyze_html(response.text, newly_found_techs)

        # 4. تحديث السياق المشترك إذا تم العثور على تقنيات جديدة فقط
        if newly_found_techs:
            with self._data_lock:
                # نحصل على القاموس الحالي من السياق
                current_techs = self.context.get_shared_data('technologies', {})

                # ندمج الجديد مع القديم، مع إعطاء الأولوية للقيم الجديدة إذا كان المفتاح موجوداً
                # (يمكن عكس هذا إذا أردنا الاحتفاظ بالقيمة الأولى المكتشفة)
                updated_techs = {**current_techs, **newly_found_techs}

                # فقط نحدث السياق إذا كان هناك تغيير فعلي
                if updated_techs != current_techs:
                    self.context.set_shared_data('technologies', updated_techs)
                    self.logger.info(f"Updated technologies: {updated_techs}")

    def _analyze_headers(self, headers: Dict[str, str], tech_dict: Dict):
        """يحلل رؤوس HTTP بحثًا عن بصمات."""
        for header_name, fingerprints in self.fingerprints['headers'].items():
            header_value = headers.get(header_name)
            if not header_value:
                continue

            for key, tech_info in fingerprints.items():
                if key.lower() in header_value.lower():
                    tech_dict.update(tech_info)

            # الإبلاغ عن تسرب إصدار الخادم (مرة واحدة فقط)
            if not self.checked_headers_for_version and header_name.lower() == 'server' and re.search(r'\d',
                                                                                                      header_value):
                self.context.add_vulnerability(
                    name="Server Version Information Leak",
                    severity="Low",
                    description=f"The web server's 'Server' header discloses its version: '{header_value}'.",
                    cwe="CWE-200",
                    remediation="Configure the web server to suppress or anonymize the 'Server' header.",
                    evidence={'header': f"Server: {header_value}"}
                )
                self.checked_headers_for_version = True  # لمنع الإبلاغ المتكرر

    def _analyze_cookies(self, cookies, tech_dict: Dict):
        """[إصلاح 3] يحلل أسماء الكوكيز من كائن cookies المهيكل."""
        if not cookies: return

        for cookie in cookies:
            cookie_name_lower = cookie.name.lower()
            for key, tech_info in self.fingerprints['cookies'].items():
                if key in cookie_name_lower:
                    tech_dict.update(tech_info)

    def _analyze_html(self, html: str, tech_dict: Dict):
        """يحلل محتوى HTML بحثًا عن بصمات."""
        for pattern, tech_info in self.fingerprints['html_content'].items():
            if pattern.search(html):
                tech_dict.update(tech_info)