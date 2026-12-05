# /scanner/modules/APIDiscoveryModule.py

import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin
import threading

# تأكد من أن PyYAML مثبت: pip install PyYAML
try:
    import yaml
except ImportError:
    yaml = None

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class APIDiscoveryModule(ScannerModule):
    """
    [النسخة النهائية V3 - معمارية ScanContext]
    تكتشف وتحلل ملفات مواصفات API (OpenAPI/Swagger) لزيادة نطاق الفحص (Coverage).
    """
    PHASE = 2  # مرحلة الاستطلاع (Recon/Discovery)

    def __init__(self, context: ScanContext):
        super().__init__(context)

        self.common_api_paths = [
            # OpenAPI / Swagger
            '/openapi.json', '/swagger.json', '/api/openapi.json', '/api/swagger.json',
            '/v1/swagger.json', '/v2/swagger.json', '/api/v1/swagger.json',
            '/swagger/v1/swagger.json', '/swagger.yaml', '/openapi.yaml', '/api.yaml',
            # Spring Boot & ASP.NET Core Paths
            '/v2/api-docs', '/v3/api-docs', '/swagger/v1/swagger.json',
            # Generic UI / Docs paths that might redirect or contain the spec
            '/api/docs/swagger.json', '/api/docs', '/docs/swagger.json', '/docs', '/swagger-ui.html',
            # GraphQL
            '/graphql', '/graphiql'
        ]

        self.max_workers = int(self.context.options.get('thread_count', 20))
        # [مهم] قفل محلي لحماية قوائم البيانات المشتركة أثناء التحديث المتوازي
        self._data_lock = threading.Lock()

    def run(self):
        self.logger.info("Starting concurrent API specification discovery...")

        urls_to_check = [urljoin(self.context.target_url, path) for path in self.common_api_paths]

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # استخدام map لتطبيق الدالة بشكل متوازٍ
            executor.map(self._check_api_path, urls_to_check)

        self.logger.info("API Discovery module finished.")

    def _check_api_path(self, spec_url: str):
        """يفحص مساراً واحداً بحثاً عن مواصفات API."""
        try:
            # مهلة قصيرة لأن هذه الطلبات يجب أن تكون سريعة (Static files)
            # [فحص 2026-12 — C2] make_request لم يعد يتعارض مع timeout=
            response = self.context.make_request('get', spec_url, timeout=5)

            if response is None or response.status_code != 200:
                return

            text = response.text
            content_type = response.headers.get('Content-Type', '').lower()

            # التحقق المرن: إما JSON/YAML واضح، أو يحتوي على كلمات مفتاحية لمواصفات Swagger/OpenAPI
            is_json_or_yaml = 'json' in content_type or 'yaml' in content_type or 'xml' in content_type  # بعض الأنظمة القديمة
            has_keywords = any(kw in text for kw in ['"openapi"', '"swagger"', 'openapi:', 'swagger:'])

            if is_json_or_yaml or has_keywords:
                self.logger.warning(f"Found potential API specification file: {spec_url}")

                self.context.add_vulnerability(
                    name="Exposed API Specification File",
                    severity="Medium",
                    description=f"An API specification file (like OpenAPI/Swagger) was publicly accessible at {spec_url}. "
                                "This reveals the entire API structure, vastly simplifying attacks.",
                    cwe="CWE-200",
                    remediation="Restrict access to API specification files in production.",
                    evidence={'url': spec_url}
                )

                # [إصلاح الخطأ 2] تمرير المتغير الصحيح (spec_url)
                self._parse_api_spec(text, spec_url, content_type)

        except Exception as e:
            self.logger.debug(f"API check failed for {spec_url}: {e}")

    def _parse_api_spec(self, content: str, spec_url: str, content_type: str):
        """يحلل محتوى المواصفات ويغذي بها السياق (ScanContext) لاختبارها لاحقاً."""
        spec_data = None

        # [إصلاح الخطأ 5] الاعتماد على المحتوى أو نوع المحتوى وليس فقط الامتداد
        try:
            # المحاولة كـ JSON أولاً (الأكثر شيوعاً)
            spec_data = json.loads(content)
        except json.JSONDecodeError:
            if yaml:
                try:
                    # [تأكيد أمان 3] استخدام safe_load
                    spec_data = yaml.safe_load(content)
                except yaml.YAMLError:
                    pass

        if not isinstance(spec_data, dict):
            self.logger.debug(f"Could not parse valid JSON/YAML object from {spec_url}")
            return

        paths = spec_data.get('paths', {})
        if not isinstance(paths, dict):
            return

        self.logger.info(f"Parsing {len(paths)} API paths from: {spec_url}")

        new_urls = set()
        new_forms = []

        # استخراج مسار الأساس للـ API (Base Path) إن وجد (OpenAPI V2/V3)
        base_path = spec_data.get('basePath', '')
        servers = spec_data.get('servers', [])
        if servers and isinstance(servers, list):
            # نأخذ أول مسار خادم (عادة يكون هو المسار النسبي)
            first_server = servers[0].get('url', '')
            if first_server.startswith('/'):
                base_path = first_server

        for path, methods in paths.items():
            if not isinstance(path, str):
                continue

            # بناء الرابط الكامل الدقيق
            full_path_url = urljoin(self.context.target_url, f"{base_path}{path}")
            new_urls.add(full_path_url)

            if isinstance(methods, dict):
                for method_name, details in methods.items():
                    if not isinstance(details, dict):
                        continue

                    # استخراج البارامترات وبناء "نموذج" وهمي ليختبره الفاحص
                    inputs = []
                    for param in details.get('parameters', []):
                        if isinstance(param, dict) and 'name' in param:
                            inputs.append({
                                'name': param.get('name'),
                                'type': 'api',
                                'in': param.get('in', 'query')  # query, path, header, cookie
                            })

                    # بعض الـ APIs تستخدم RequestBody بدلاً من Parameters
                    if 'requestBody' in details:
                        # تبسيط: إذا كان هناك RequestBody، أضف حقل عام يمثل الجسم (Payload)
                        inputs.append({'name': 'body_payload', 'type': 'api_body', 'in': 'body'})

                    content_type_hints = str(details).lower()
                    content_type_flag = 'xml' if 'xml' in content_type_hints else 'json'

                    api_form = {
                        'url': full_path_url,
                        'method': method_name.lower(),
                        'inputs': inputs,
                        'source': f'API Spec: {spec_url}',
                        'content_type': content_type_flag  # <-- هذه العلامة التي تنتظرها XXEModule
                    }

                    new_forms.append(api_form)

        # [إصلاح الخطأ 4] التحديث الآمن للسياق باستخدام القفل المحلي
        if new_urls or new_forms:
            with self._data_lock:
                shared_urls = self.context.get_shared_data('urls_found', set())
                shared_urls.update(new_urls)
                self.context.set_shared_data('urls_found', shared_urls)

                shared_forms = self.context.get_shared_data('forms_found', [])
                for f in new_forms:
                    if f not in shared_forms:
                        shared_forms.append(f)
                self.context.set_shared_data('forms_found', shared_forms)

            self.logger.info(f"Added {len(new_urls)} URLs and {len(new_forms)} endpoints to scan context.")