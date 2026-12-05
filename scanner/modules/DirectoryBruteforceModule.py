# /scanner/modules/DirectoryBruteForceModule.py

import os
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin
import threading

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class DirectoryBruteforceModule(ScannerModule):
    """
    [النسخة النهائية V3 - معمارية ScanContext]
    وحدة تخمين المجلدات والملفات باستخدام قائمة كلمات ديناميكية.
    - تستخدم قوائم كلمات متخصصة حسب التقنيات المكتشفة.
    - تستخدم طلبات HEAD مع fallback إلى GET لزيادة الدقة.
    """
    PHASE = 2  # مرحلة الاستطلاع

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(self.context.options.get('thread_count', 20))

        # قوائم كلمات افتراضية
        self.wordlists = {
            'common': ['admin', 'login', 'dashboard', 'test', 'api', 'uploads', 'backup', 'wp-admin', 'phpmyadmin',
                       'logs'],
            'sensitive': ['.git/HEAD', '.env', 'config.php.bak', 'app.log', 'error.log', 'docker-compose.yml',
                          'Makefile', 'WEB-INF/web.xml']
        }

        # قفل لحماية البيانات المشتركة أثناء التحديث المتوازي
        self._data_lock = threading.Lock()

    def run(self):
        self.logger.info("Starting Directory Bruteforce module...")

        # 1. تحميل قوائم الكلمات الديناميكية
        paths_to_check = self._load_dynamic_wordlists()

        self.logger.info(f"Directory Bruteforce checking {len(paths_to_check)} paths with {self.max_workers} workers.")

        # 2. تنفيذ الفحص بالتوازي
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            executor.map(self._check_path, paths_to_check)

        self.logger.info("Directory Bruteforce module finished.")

    def _load_dynamic_wordlists(self) -> list:
        """يُعد قائمة الكلمات النهائية بناءً على التقنيات المكتشفة."""
        techs = self.context.get_shared_data('technologies', {})

        # يمكنك توسيع هذا الجزء بسهولة لدعم تقنيات أخرى (PHP, Node.js, etc.)
        if 'wordpress' in techs:
            self.wordlists['common'].extend(['wp-content', 'wp-includes', 'xmlrpc.php'])
            self.logger.info("Added WordPress-specific paths to wordlist.")
        elif 'java' in techs.get('language', ''):
            self.wordlists['sensitive'].extend(['/META-INF/MANIFEST.MF'])
            self.logger.info("Added Java-specific paths to wordlist.")

        return self.wordlists['common'] + self.wordlists['sensitive']

    def _check_path(self, path: str):
        """يفحص مساراً واحداً باستخدام HEAD ثم GET كخيار احتياطي."""
        url = urljoin(self.context.target_url, path.lstrip('/'))
        response = None

        try:
            # [إصلاح 2] محاولة استخدام HEAD أولاً لأنه أسرع
            # [فحص 2026-12 — C2] make_request لم يعد يتعارض مع timeout=
            response = self.context.make_request('head', url, timeout=5, allow_redirects=False)

            # إذا فشل HEAD أو أعاد رمز حالة غير متوقع، جرب GET
            if response is None or response.status_code >= 500:
                # استخدم stream=True لعدم تنزيل المحتوى بالكامل إذا كان كبيراً
                response = self.context.make_request('get', url, timeout=5, allow_redirects=False, stream=True)

            if response is not None and response.status_code in [200, 401, 403]:
                self._process_found_path(path, url, response.status_code)

        except Exception as e:
            self.logger.debug(f"Path check for {url} failed: {e}")

    def _process_found_path(self, path: str, url: str, status_code: int):
        """يعالج المسار الذي تم العثور عليه (يسجل الثغرة ويحدث السياق)."""
        is_sensitive = path in self.wordlists['sensitive']
        log_level = self.logger.warning if is_sensitive else self.logger.info
        log_level(f"Found {'SENSITIVE' if is_sensitive else 'interesting'} path: {url} (Status: {status_code})")

        # [إصلاح 3] تحديث السياق بطريقة آمنة للتزامن (Thread-safe)
        with self._data_lock:
            interesting_paths = self.context.get_shared_data('interesting_paths', set())
            interesting_paths.add(url)
            self.context.set_shared_data('interesting_paths', interesting_paths)

        if is_sensitive:
            self.context.add_vulnerability(
                name="Sensitive File/Directory Exposed",
                severity="High",
                description=f"A potentially sensitive resource was discovered at '{path}'. Exposing files like '.git' or '.env' can lead to critical information disclosure.",
                cwe="CWE-538",  # File and Directory Information Exposure
                remediation="Ensure that sensitive configuration, backup, and version control files are not publicly accessible.",
                evidence={'url': url, 'status_code': status_code}
            )