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
from ..safe_assessment import is_safe_assessment, is_critical_route_active_test_allowed


class GraphQLSecurityModule(ScannerModule):
    PHASE = 4

    MAX_ENDPOINTS = 4
    MAX_SCHEMA_TYPES = 120
    MAX_SCHEMA_FIELDS = 500
    MAX_SCHEMA_RESPONSE_BYTES = 220_000
    SENSITIVE_SCHEMA_NAME = re.compile(
        r"(?i)(?:password|passwd|secret|token|authorization|credential|cookie|session|"
        r"api[_-]?key|private[_-]?key|signature|otp|totp|csrf|xsrf|"
        r"email|phone|address|ssn|dob)"
    )
    SQL_ERROR_SIGNS = re.compile(
        r'SQL syntax|syntax error|unterminated string|extractvalue|SQLSTATE|ORA-\d{5}|'
        r'psycopg2?|MySQLSyntax|sqlite3?\.', re.I)

    def run(self):
        self.logger.info("GraphQL module: starting...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_adaptive_read_only_checks()
            return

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
            if not is_critical_route_active_test_allowed(endpoint, getattr(self.context, "options", {})):
                continue
            if self._confirm_graphql(endpoint):
                tested += 1
                self.logger.info(f"GraphQL: confirmed endpoint {endpoint}")
                self._run_graphql_tests(endpoint, graphql_payloads)

        self.logger.info("GraphQL module finished.")


    def _run_adaptive_read_only_checks(self):
        """Use low-cost query and schema introspection probes; never batch or invoke mutations."""
        endpoints = self._collect_candidate_endpoints()
        summary = {
            "mode": "adaptive_read_only",
            "endpoints_discovered": len(endpoints),
            "endpoints_confirmed": 0,
            "introspection_enabled": 0,
            "field_suggestion_leaks": 0,
            "schema_types_discovered": 0,
            "schema_fields_discovered": 0,
            "schema_inventory": [],
            "batching_attempted": False,
            "mutation_attempted": False,
            "critical_routes_skipped_without_approval": 0,
        }
        schema_inventory = []
        for endpoint in endpoints[:self.MAX_ENDPOINTS]:
            if self.context.remaining_scan_seconds <= 0:
                break
            if not is_critical_route_active_test_allowed(endpoint, getattr(self.context, "options", {})):
                summary["critical_routes_skipped_without_approval"] += 1
                continue
            probe = self._post_query(endpoint, "{ __typename }")
            if not self._looks_graphql(probe):
                continue
            summary["endpoints_confirmed"] += 1

            schema_query = (
                "query ESSchemaSurfaceProbe { "
                "__schema { "
                "queryType { name fields { name } } "
                "mutationType { name } subscriptionType { name } "
                "types { name kind fields { name } inputFields { name } } "
                "} }"
            )
            response = self._post_query(endpoint, schema_query)
            if got_response(response) and response.status_code == 200:
                body = str(response.text or "")
                if len(body.encode("utf-8", errors="replace")) > self.MAX_SCHEMA_RESPONSE_BYTES:
                    body = ""
                try:
                    data = json.loads(body) if body else {}
                except (TypeError, ValueError):
                    data = {}
                graphql_data = data.get("data", {}) if isinstance(data, dict) else {}
                schema = graphql_data.get("__schema") if isinstance(graphql_data, dict) else None
                if isinstance(schema, dict) and isinstance(schema.get("types"), list):
                    summary["introspection_enabled"] += 1
                    type_records = []
                    field_count = 0
                    for raw_type in schema.get("types", [])[:self.MAX_SCHEMA_TYPES]:
                        if not isinstance(raw_type, dict):
                            continue
                        type_name = str(raw_type.get("name") or "")[:120]
                        type_kind = str(raw_type.get("kind") or "")[:32]
                        if not type_name or type_name.startswith("__"):
                            continue
                        fields = []
                        for field_collection in ("fields", "inputFields"):
                            for raw_field in (raw_type.get(field_collection) or [])[:100]:
                                if not isinstance(raw_field, dict):
                                    continue
                                field_name = str(raw_field.get("name") or "")[:100]
                                if (
                                    not field_name
                                    or field_name.startswith("__")
                                    or self.SENSITIVE_SCHEMA_NAME.search(field_name)
                                ):
                                    continue
                                if field_name not in fields and field_count < self.MAX_SCHEMA_FIELDS:
                                    fields.append(field_name)
                                    field_count += 1
                        type_records.append({
                            "name": type_name,
                            "kind": type_kind,
                            "fields": fields[:80],
                        })
                    root_types = {
                        key: str((schema.get(key) or {}).get("name") or "")[:120]
                        for key in ("queryType", "mutationType", "subscriptionType")
                        if isinstance(schema.get(key), dict)
                    }
                    inventory_item = {
                        "url": endpoint,
                        "root_types": root_types,
                        "types": type_records,
                        "type_count": len(type_records),
                        "field_count": field_count,
                    }
                    schema_inventory.append(inventory_item)
                    summary["schema_types_discovered"] += len(type_records)
                    summary["schema_fields_discovered"] += field_count
                    self._report(
                        endpoint,
                        name="GraphQL Schema Introspection Enabled",
                        severity="Info",
                        description=(
                            "The endpoint returned schema metadata to a read-only introspection query. "
                            "Type and non-sensitive field names were added to the application map; "
                            "query variables and returned business data were not retained."
                        ),
                        remediation="Restrict schema introspection to authenticated development contexts where appropriate.",
                        evidence={
                            "url": endpoint,
                            "query_kind": "read_only_schema_metadata",
                            "types_returned": len(type_records),
                            "non_sensitive_fields_recorded": field_count,
                            "mutation_attempted": False,
                        },
                    )

            unknown_field = "esscanUnknownField" + __import__("hashlib").sha256(endpoint.encode()).hexdigest()[:6]
            suggestion_query = "{ " + unknown_field + " }"
            suggestion = self._post_query(endpoint, suggestion_query)
            if got_response(suggestion) and "did you mean" in str(suggestion.text or "").lower():
                summary["field_suggestion_leaks"] += 1
                self._report(
                    endpoint,
                    name="GraphQL Field Suggestion Information Disclosure",
                    severity="Info",
                    description=(
                        "The GraphQL validation error disclosed field-name suggestions for an "
                        "unknown field. This helps map the schema but does not execute a mutation."
                    ),
                    remediation="Consider generic validation errors for unauthenticated clients.",
                    evidence={
                        "url": endpoint,
                        "query_kind": "unknown_field_validation",
                        "unknown_field": unknown_field,
                        "mutation_attempted": False,
                    },
                )

        summary["schema_inventory"] = [
            {
                "url": item["url"],
                "type_count": item["type_count"],
                "field_count": item["field_count"],
                "root_types": item["root_types"],
            }
            for item in schema_inventory
        ]
        self.context.set_shared_data("graphql_schema_inventory", schema_inventory)
        self.context.set_shared_data("graphql_adaptive_summary", summary)
        self.logger.info("Adaptive GraphQL summary: %s", summary)

    # ----------------------------------------------------------------- مساعدات

    def _post_query(self, endpoint: str, query: str):
        """يرسل استعلام GraphQL كـ JSON ويعيد الاستجابة (أو None)."""
        try:
            return self.context.make_request(
                'post', endpoint, json={'query': query}, assessment_read_only=True
            )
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
        """Collect conventional routes and protocol-classified browser-discovered GraphQL endpoints.

        Browser observations contain only the protocol marker and sanitized URL; request
        query text and variables are deliberately not needed to discover a custom route.
        Observed endpoints are prioritized ahead of guessed paths so MAX_ENDPOINTS does
        not starve real application traffic.
        """
        candidates = []

        observations = self.context.get_shared_data("browser_network_observations", []) or []
        if isinstance(observations, list):
            for item in observations:
                if not isinstance(item, dict):
                    continue
                protocol = str(item.get("protocol", "")).lower()
                request_type = str(item.get("request_content_type", "")).lower()
                response_type = str(item.get("response_mime_type", "")).lower()
                is_graphql = (
                    protocol == "graphql"
                    or bool(item.get("graphql_operation_present"))
                    or "application/graphql" in request_type
                    or "graphql" in response_type
                )
                if not is_graphql:
                    continue
                endpoint = item.get("url")
                if isinstance(endpoint, str) and endpoint:
                    candidates.append(
                        endpoint if endpoint.startswith(("http://", "https://"))
                        else urljoin(self.context.target_url, endpoint)
                    )

        # JavaScript/API miners often identify custom endpoint names and conventional routes.
        for key in ("js_endpoints", "apis_found"):
            found = self.context.get_shared_data(key) or set()
            for endpoint in list(found):
                if isinstance(endpoint, str) and "graphql" in endpoint.lower():
                    candidates.append(
                        endpoint if endpoint.startswith(("http://", "https://"))
                        else urljoin(self.context.target_url, endpoint)
                    )

        for endpoint in list(self.context.get_shared_data("urls_found", set()) or []):
            if isinstance(endpoint, str) and "graphql" in endpoint.lower():
                candidates.append(
                    endpoint if endpoint.startswith(("http://", "https://"))
                    else urljoin(self.context.target_url, endpoint)
                )

        # Guessed paths are last: a detected custom endpoint must be tested first.
        for path in ("/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/graphiql"):
            candidates.append(urljoin(self.context.target_url, path))

        in_scope = getattr(self.context, "is_in_scope", None)
        seen, unique = set(), []
        for endpoint in candidates:
            if not isinstance(endpoint, str) or not endpoint:
                continue
            if callable(in_scope) and not in_scope(endpoint):
                continue
            if endpoint not in seen:
                seen.add(endpoint)
                unique.append(endpoint)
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
