"""[V8 — وحدة جديدة] أمان GraphQL.

تكتشف نقاط نهاية GraphQL (من تعدين JS ومن المسارات الشائعة) ثم تفحص:
  1. استبطان المخطط مفتوح (Introspection) — كشف كامل لهيكل الـ API.
  2. تسريب اقتراحات الحقول في الأخطاء (Field Suggestions).
  3. إساءة الدفعات (Batching) — عشرات الاستعلامات في طلب واحد (DoS).
  4. غياب حدود التعقيد (Parser Load).
  5. حقن SQL عبر وسائط GraphQL النصية.

كل الحمولات تُقرأ من payloads.json → فئة "graphql"، وكل الطلبات عبر
make_request (فرض النطاق + الحصر).
"""

import json
import re
from urllib.parse import urljoin

from ..base_module import ScannerModule, got_response


class GraphQLSecurityModule(ScannerModule):
    PHASE = 4

    MAX_ENDPOINTS = 4
    SQL_ERROR_SIGNS = re.compile(
        r'SQL syntax|syntax error|unterminated string|extractvalue|SQLSTATE|ORA-\d{5}|'
        r'psycopg2?|MySQLSyntax|sqlite3?\.', re.I)

    def run(self):
        self.logger.info("GraphQL module: starting...")

        graphql_payloads = self.context.payloads.get('graphql', [])
        if not graphql_payloads:
            self.logger.warning("GraphQL: no payloads category found. Skipping.")
            return

        endpoints = self._collect_candidate_endpoints()
        if not endpoints:
            self.logger.info("GraphQL: no candidate endpoints found. Skipping.")
            return

        tested = 0
        for endpoint in endpoints:
            if tested >= self.MAX_ENDPOINTS:
                break
            if self._confirm_graphql(endpoint):
                tested += 1
                self.logger.info(f"GraphQL: confirmed endpoint {endpoint}")
                self._run_graphql_tests(endpoint, graphql_payloads)

        self.logger.info("GraphQL module finished.")

    # ----------------------------------------------------------------- مساعدات

    def _post_query(self, endpoint: str, query: str):
        """يرسل استعلام GraphQL كـ JSON ويعيد الاستجابة (أو None)."""
        try:
            return self.context.make_request('post', endpoint, json={'query': query})
        except Exception:
            return None

    def _looks_graphql(self, response) -> bool:
        """هل الاستجابة تبدو كاستجابة GraphQL (200 + مفاتيح data/errors/__typename)؟"""
        if not got_response(response) or response.status_code != 200:
            return False
        text = (response.text or '')[:3000]
        return ('__typename' in text or '"data"' in text or '"errors"' in text
                or 'graphql' in text.lower())

    def _confirm_graphql(self, endpoint: str) -> bool:
        probe = next((p for p in self.context.payloads.get('graphql', [])
                      if p.get('type') == 'probe' and '__typename' in p.get('value', '')), None)
        query = probe['value'] if probe else '{__typename}'
        response = self._post_query(endpoint, query)
        return self._looks_graphql(response)

    def _collect_candidate_endpoints(self):
        """يجمع مرشحي GraphQL: مسارات شائعة + ما كشفه تعدين JS (js_endpoints/apis_found)."""
        candidates = []

        # 1) المسارات الشائعة
        for path in ['/graphql', '/api/graphql', '/v1/graphql', '/v2/graphql', '/graphiql']:
            candidates.append(urljoin(self.context.target_url, path))

        # 2) ما استخرجه DeepDiscovery من الـ JS والـ APIs
        for key in ('js_endpoints', 'apis_found'):
            found = self.context.get_shared_data(key) or set()
            for u in list(found):
                if isinstance(u, str) and 'graphql' in u.lower():
                    candidates.append(u if u.startswith('http') else urljoin(self.context.target_url, u))

        # 3) روابط الزحف التي تحوي graphql
        for u in list(self.context.get_shared_data('urls_found', set())):
            if isinstance(u, str) and 'graphql' in u.lower() and u not in candidates:
                candidates.append(u)

        seen, unique = set(), []
        for c in candidates:
            if c not in seen:
                seen.add(c)
                unique.append(c)
        return unique

    # ------------------------------------------------------------------- الفحوص

    def _run_graphql_tests(self, endpoint: str, payloads: list):
        for p in payloads:
            p_type = p.get('type', '')
            value = p.get('value', '')

            if p_type in ('probe', 'mutation'):      # استعملنا probe للتوكيد فقط
                continue

            elif p_type == 'introspection':
                response = self._post_query(endpoint, value)
                if got_response(response) and response.status_code == 200:
                    text = (response.text or '')
                    if '__schema' in text and ('"types"' in text or '"queryType"' in text):
                        self._report(
                            endpoint,
                            name="GraphQL Introspection Enabled",
                            severity="Medium",
                            description="The GraphQL schema is fully enumerable via introspection; attackers "
                                        "can map the entire API surface and find hidden fields/mutations.",
                            remediation="Disable introspection in production, or gate it behind authentication. "
                                        "Enforce query allowlists.",
                            evidence={'url': endpoint, 'query_type': 'introspection',
                                      'response_snippet': text[:200]}
                        )

            elif p_type == 'fingerprint':
                response = self._post_query(endpoint, value)
                if got_response(response) and response.status_code in (200, 400):
                    text = (response.text or '')
                    if 'did you mean' in text.lower():
                        self._report(
                            endpoint,
                            name="GraphQL Field Suggestion Error Leak",
                            severity="Low",
                            description="Error responses suggest valid field names, helping attackers "
                                        "enumerate the schema without introspection.",
                            remediation="Return generic validation errors; never echo field suggestions in production.",
                            evidence={'url': endpoint, 'query_type': 'field-suggestion',
                                      'response_snippet': text[:200]}
                        )

            elif p_type == 'dos-probe':
                if value.startswith('['):
                    # دفعات: قائمة استعلامات في طلب واحد
                    try:
                        batch = json.loads(value)
                        response = self.context.make_request('post', endpoint, json=batch)
                        if got_response(response) and response.status_code == 200:
                            text = (response.text or '')
                            batch_count = text.count('"data"')
                            if batch_count >= 2:
                                self._report(
                                    endpoint,
                                    name="GraphQL Batching Abuse Possible (DoS)",
                                    severity="Medium",
                                    description=f"The server executed {batch_count} queries in a single "
                                                "batched request with no limit.",
                                    remediation="Limit batch size (e.g. max 5 queries per request) or disable batching.",
                                    evidence={'url': endpoint, 'query_type': 'batching',
                                              'batch_size_sent': len(batch),
                                              'response_snippet': text[:200]}
                                )
                    except (json.JSONDecodeError, TypeError):
                        pass
                else:
                    # حمولة تحميل المحلل: تعمل؟ إذن لا حد تعقيد
                    response = self._post_query(endpoint, value)
                    if got_response(response) and response.status_code == 200:
                        text = (response.text or '')
                        if '"data"' in text and 'complexity' not in text.lower() and 'depth' not in text.lower():
                            self._report(
                                endpoint,
                                name="Potential: No GraphQL Query Complexity Limits",
                                severity="Low",
                                description="A 20-field query executed successfully with no complexity/"
                                            "depth rejection observed.",
                                remediation="Enforce query depth/cost analysis (e.g. graphql-cost-limit) "
                                            "and rate-limit per IP/token.",
                                evidence={'url': endpoint, 'query_type': 'parser-load',
                                          'response_snippet': text[:200]}
                            )

            elif p_type == 'injection':
                response = self._post_query(endpoint, value)
                if got_response(response):
                    text = (response.text or '')
                    if self.SQL_ERROR_SIGNS.search(text):
                        self._report(
                            endpoint,
                            name="SQL Injection via GraphQL Argument (Detected)",
                            severity="High",
                            description="A SQL error signature appeared after injecting a quote into a "
                                        "GraphQL string argument.",
                            remediation="Parameterize every resolver's DB access; validate argument types; "
                                       "normalize error responses.",
                            evidence={'url': endpoint, 'query_type': 'string-argument-injection',
                                      'payload': value, 'response_snippet': text[:200]}
                        )

    def _report(self, endpoint: str, name: str, severity: str, description: str, remediation: str, evidence: dict):
        evidence.setdefault('url', endpoint)
        self.context.add_vulnerability(
            name=name, severity=severity, description=description, cwe="CWE-200",
            remediation=remediation, evidence=evidence
        )
