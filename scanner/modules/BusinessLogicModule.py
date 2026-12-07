# /scanner/modules/BusinessLogicModule.py

import json
import os
import re
from urllib.parse import urlparse, urljoin
import time
from copy import deepcopy
from difflib import SequenceMatcher
from typing import Any, Optional, Dict
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment


class BusinessLogicModule(ScannerModule):
    """
    [V4 - The Ultimate Edition]
    - دعم الاستخراج من رؤوس الاستجابة (Headers).
    - تأخير آمن (Polite Delay) للتنفيذ المتوازي.
    - دعم مقارنة الاستجابات الأصلية والمعدلة.
    - تجهيز مبدئي لدعم Multipart/Form-Data.
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        # [إصلاح 1] احترام إعدادات التأخير وتخفيض عدد العمال الافتراضي للتكرار
        self.polite_delay = float(self.context.options.get('polite_delay', 0.1))
        self.max_workers = int(self.context.options.get('thread_count', 5))  # خفضناه لمنع الـ DoS أثناء الـ Iteration

    def run(self):
        self.logger.info("Starting Business Logic Analysis module...")
        if is_safe_assessment(self.context.options):
            self._inventory_workflows_without_execution()
            return

        # [فحص 2026-12 — نتيجة C7] المسار الصحيح: جذر المشروع (options['project_root']
        # يضبطه المحرك) — كان يحسب scanner/workflows غير الموجود فيتخطى كل الاختبارات.
        workflow_dir = self.context.options.get('workflow_dir') \
            or os.path.join(self.context.options.get('project_root', os.getcwd()), 'workflows')

        if not os.path.isdir(workflow_dir):
            self.logger.info(f"Workflows directory not found at '{workflow_dir}'. Skipping Business Logic tests.")
            return

        for filename in os.listdir(workflow_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(workflow_dir, filename)
                self.logger.info(f"Executing workflow: {filename}")
                self._execute_workflow(filepath)

        self.logger.info("Business Logic Analysis module finished.")


    @staticmethod
    def _workflow_request_steps(workflow):
        """Flatten the workflow's request steps without executing them."""
        groups = []
        auth = workflow.get("auth_flow", {})
        if isinstance(auth, dict):
            groups.extend(auth.get("steps", []) or [])
        groups.extend(workflow.get("steps", []) or [])
        return [step for step in groups if isinstance(step, dict) and isinstance(step.get("request"), dict)]

    @classmethod
    def _workflow_field_names(cls, value, depth=0):
        if depth > 6:
            return set()
        names = set()
        if isinstance(value, dict):
            for key, nested in value.items():
                if isinstance(key, str):
                    names.add(key.casefold())
                names.update(cls._workflow_field_names(nested, depth + 1))
        elif isinstance(value, list):
            for nested in value[:40]:
                names.update(cls._workflow_field_names(nested, depth + 1))
        return names

    def _inventory_workflows_without_execution(self):
        """Infer business invariants from workflow definitions without replaying transactions."""
        workflow_dir = self.context.options.get("workflow_dir") or os.path.join(
            self.context.options.get("project_root", os.getcwd()), "workflows"
        )
        inventory = []
        findings = []

        sensitive_value_keys = {
            "password", "passwd", "secret", "token", "authorization",
            "cookie", "session", "jwt", "api_key", "apikey",
        }
        invariant_rules = {
            "price_and_amount_integrity": re.compile(
                r"(?i)(?:^|_)(?:price|amount|total|subtotal|fee|balance|credit|debit)(?:$|_)"
            ),
            "quantity_and_inventory": re.compile(
                r"(?i)(?:^|_)(?:quantity|qty|stock|inventory|units)(?:$|_)"
            ),
            "object_ownership_and_authorization": re.compile(
                r"(?i)(?:^|_)(?:user|owner|account|cart|order|invoice|profile|tenant|resource)(?:_?id)?(?:$|_)"
            ),
            "coupon_and_discount_rules": re.compile(
                r"(?i)(?:^|_)(?:coupon|promo|discount|voucher|reward)(?:_?code)?(?:$|_)"
            ),
            "workflow_state_transitions": re.compile(
                r"(?i)(?:^|_)(?:status|state|stage|transaction|payment|confirm|approve|cancel)(?:$|_)"
            ),
        }

        if os.path.isdir(workflow_dir):
            for filename in sorted(os.listdir(workflow_dir)):
                if not filename.endswith(".json"):
                    continue
                filepath = os.path.join(workflow_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as stream:
                        workflow = json.load(stream)
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(workflow, dict):
                    continue

                steps = self._workflow_request_steps(workflow)
                methods = set()
                endpoint_inventory = []
                field_names = set()
                stateful_reasons = []
                for step in steps:
                    request = step.get("request", {})
                    method = str(request.get("method", "GET")).upper()
                    route = str(request.get("path", "/"))
                    methods.add(method)
                    parsed_route = urljoin(self.context.target_url, route)
                    route_path = urlparse(parsed_route).path
                    endpoint_inventory.append({
                        "step_id": str(step.get("step_id", "")),
                        "method": method,
                        "path": route_path,
                    })
                    field_names.update(self._workflow_field_names({
                        "json_body": request.get("json_body", {}),
                        "data": request.get("data", {}),
                        "params": request.get("params", {}),
                    }))
                    if method not in {"GET", "HEAD", "OPTIONS"}:
                        stateful_reasons.append(
                            f"{method} {route_path} is not a read-only HTTP operation"
                        )
                    if request.get("files"):
                        stateful_reasons.append(f"{route_path} includes file upload semantics")

                # Test-case declarations often reveal the intended invariant even
                # when the target request itself is stateful. Values are not copied.
                test_case_inventory = []
                declared_case_names = []
                for case in workflow.get("test_cases", []) or []:
                    if not isinstance(case, dict):
                        continue
                    mutations = case.get("mutations", {}) or {}
                    mutation_fields = [
                        str(name) for name in mutations.keys()
                        if isinstance(name, str)
                    ] if isinstance(mutations, dict) else []
                    field_names.update(name.casefold() for name in mutation_fields)
                    case_name = str(case.get("name", "Unnamed test case"))
                    declared_case_names.append(case_name)
                    target_id = str(case.get("target_step", ""))
                    target_step = next(
                        (item for item in steps if str(item.get("step_id", "")) == target_id),
                        None,
                    )
                    target_request = target_step.get("request", {}) if target_step else {}
                    target_method = str(target_request.get("method", "GET")).upper()
                    target_path = urlparse(urljoin(
                        self.context.target_url,
                        str(target_request.get("path", "/")),
                    )).path
                    has_mutation = bool(mutation_fields)
                    test_case_inventory.append({
                        "name": case_name,
                        "target_step": target_id,
                        "target_method": target_method,
                        "target_path": target_path,
                        "mutated_fields": mutation_fields,
                        "has_prerequisites": bool(case.get("prerequisites")),
                        "assertion_type": str(
                            (case.get("assertion") or {}).get("type", "unspecified")
                            if isinstance(case.get("assertion"), dict) else "unspecified"
                        ),
                        "execution_skipped": True,
                    })

                detected_invariants = [
                    invariant for invariant, pattern in invariant_rules.items()
                    if any(pattern.search(name) for name in field_names)
                    or any(pattern.search(case_name) for case_name in declared_case_names)
                ]
                contains_auth_flow = bool(
                    isinstance(workflow.get("auth_flow"), dict)
                    and workflow["auth_flow"].get("steps")
                )
                has_test_mutations = any(
                    item["mutated_fields"] for item in test_case_inventory
                )
                read_only_only = bool(steps) and not stateful_reasons and not has_test_mutations and not contains_auth_flow

                entry = {
                    "workflow_file": filename,
                    "workflow_name": str(workflow.get("name", filename)),
                    "declared_methods": sorted(methods),
                    "endpoint_steps": endpoint_inventory[:40],
                    "business_invariants_detected": detected_invariants,
                    "test_cases": test_case_inventory[:40],
                    "contains_auth_flow": contains_auth_flow,
                    "contains_state_changing_steps": bool(stateful_reasons),
                    "read_only_only": read_only_only,
                    "execution_attempted": False,
                    "stateful_reasons": stateful_reasons[:12],
                }
                inventory.append(entry)

                if detected_invariants:
                    finding = {
                        "name": "Business Logic Invariant Review Candidate",
                        "severity": "Info",
                        "description": (
                            "The workflow definition contains fields and state transitions associated "
                            "with business-critical invariants. The scanner extracted a review model "
                            "from the workflow declaration; it did not replay authentication, submit "
                            "transactions, alter balances, apply coupons, or modify records."
                        ),
                        "cwe": "CWE-840",
                        "remediation": (
                            "Validate each invariant server-side and atomically at the final state "
                            "transition. Use synthetic records and isolated staging accounts for any "
                            "later stateful validation."
                        ),
                        "evidence": {
                            "workflow_file": filename,
                            "workflow_name": entry["workflow_name"],
                            "invariants": detected_invariants,
                            "endpoint_steps": endpoint_inventory[:20],
                            "declared_test_case_names": declared_case_names[:20],
                            "workflow_execution_attempted": False,
                            "state_change_attempted": False,
                            "sensitive_values_retained": False,
                        },
                        "confidence": 0.50,
                    }
                    findings.append(finding)

        self.context.set_shared_data("business_logic_workflow_inventory", inventory)
        self.context.set_shared_data("business_logic_invariant_candidates", [
            item["evidence"] for item in findings
        ])
        for finding in findings:
            self.context.add_vulnerability(**finding)

        self._inventory_discovered_api_invariants()

        self.logger.info(
            "Business logic static reasoning completed: %s workflow(s), %s invariant candidate(s); no workflow executed.",
            len(inventory), len(findings),
        )

    def _inventory_discovered_api_invariants(self):
        """Infer business invariants from discovered API contracts without sending requests."""
        patterns = {
            "price_and_amount_integrity": re.compile(
                r"(?i)(?:^|[^\w])(?:price|amount|total|subtotal|fee|balance|credit|debit|cost|rate)(?:$|[^\w])|"
                r"(?:سعر|مبلغ|قيمة|رصيد|تكلفة)"
            ),
            "quantity_and_inventory": re.compile(
                r"(?i)(?:^|[^\w])(?:quantity|qty|stock|inventory|units|available_count)(?:$|[^\w])|"
                r"(?:كمية|مخزون|وحدات)"
            ),
            "object_ownership_and_authorization": re.compile(
                r"(?i)(?:^|[^\w])(?:owner|user|account|cart|order|invoice|profile|tenant|resource)_?id?(?:$|[^\w])|"
                r"(?:مالك|مستخدم|حساب|طلب|ملف)"
            ),
            "coupon_and_discount_rules": re.compile(
                r"(?i)(?:^|[^\w])(?:coupon|promo|discount|voucher|reward|redeem)(?:_?code)?(?:$|[^\w])|"
                r"(?:قسيمة|كوبون|خصم|مكافأة)"
            ),
            "workflow_state_transitions": re.compile(
                r"(?i)(?:^|[^\w])(?:status|state|stage|transaction|payment|confirm|approve|cancel|finalize)(?:$|[^\w])|"
                r"(?:حالة|معاملة|دفع|تأكيد|موافقة|إلغاء)"
            ),
        }
        stateful_actions = {
            "create", "update", "delete", "remove", "destroy", "transfer",
            "checkout", "purchase", "redeem", "claim", "reserve", "booking",
            "confirm", "approve", "cancel", "submit", "apply", "consume",
            "withdraw", "deposit", "charge", "finalize", "place", "pay",
        }
        readonly_types = {"query", "read", "read_only", "readonly"}
        records = []
        findings = []
        seen = set()

        for form in self.context.get_shared_data("forms_found", []) or []:
            if not isinstance(form, dict) or not form.get("url"):
                continue
            url = str(form.get("url", ""))
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue

            method = str(form.get("method", "GET")).upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                continue

            operation = form.get("operation", {})
            operation = operation if isinstance(operation, dict) else {}
            operation_type = str(
                form.get("operation_type")
                or form.get("graphql_operation")
                or operation.get("operation_type")
                or operation.get("type")
                or ""
            ).strip().casefold()
            route_tokens = {
                token.casefold()
                for token in re.split(r"[/_.\-]+", parsed.path or "")
                if token
            }
            action_matches = sorted(route_tokens.intersection(stateful_actions))
            explicit_stateful = operation_type in {
                "mutation", "write", "stateful", "action"
            }
            stateful_route = bool(action_matches)
            stateful_method = method in {"POST", "PUT", "PATCH", "DELETE"}
            if not (explicit_stateful or stateful_route or (
                stateful_method and operation_type not in readonly_types
            )):
                continue

            field_names = []
            semantic_fragments = [
                parsed.path,
                str(form.get("summary", "") or ""),
                str(form.get("description", "") or ""),
                str(operation.get("summary", "") or ""),
                str(operation.get("description", "") or ""),
            ]
            for field in form.get("inputs", []) or []:
                if not isinstance(field, dict):
                    continue
                name = str(field.get("name") or field.get("property") or field.get("key") or "")
                description = str(field.get("description", "") or "")
                if name:
                    field_names.append(name)
                    semantic_fragments.append(name)
                if description:
                    semantic_fragments.append(description)

            semantic_text = " ".join(semantic_fragments)
            detected = [
                invariant for invariant, pattern in patterns.items()
                if pattern.search(semantic_text)
            ]
            if not detected:
                continue

            key = (parsed.scheme, parsed.netloc, parsed.path, method)
            if key in seen:
                continue
            seen.add(key)

            record = {
                "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                "method": method,
                "operation_id": form.get("operation_id") or operation.get("operationId"),
                "operation_type": operation_type or None,
                "field_names": sorted(set(field_names))[:40],
                "business_invariants_detected": detected,
                "stateful_route_signals": action_matches,
                "candidate_only": True,
                "request_sent": False,
                "state_change_attempted": False,
            }
            records.append(record)
            findings.append({
                "name": "Discovered API Business Invariant Review Candidate",
                "severity": "Info",
                "description": (
                    "The discovered API contract exposes business-sensitive fields or workflow transitions "
                    "that commonly require server-side invariants. The scanner inferred the review surface "
                    "from endpoint metadata only; it did not send requests, mutate objects, or exercise "
                    "payment, inventory, coupon, or ownership transitions."
                ),
                "cwe": "CWE-840",
                "remediation": (
                    "Validate prices, quantities, ownership, discounts, limits, and state transitions on "
                    "the server. Perform final checks and updates atomically, with authorization on every "
                    "object operation and idempotency controls where appropriate."
                ),
                "evidence": {
                    **record,
                    "sensitive_values_retained": False,
                    "business_invariants": detected,
                },
                "confidence": 0.45,
            })

        self.context.set_shared_data("business_logic_api_inventory", records)
        self.context.set_shared_data("business_logic_api_summary", {
            "endpoints_reviewed": len(self.context.get_shared_data("forms_found", []) or []),
            "stateful_api_candidates": len(records),
            "requests_sent": 0,
            "state_change_attempted": False,
        })
        for finding in findings:
            self.context.add_vulnerability(**finding)

    def _execute_workflow(self, filepath: str):
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                workflow = json.load(f)
        except (json.JSONDecodeError, FileNotFoundError) as e:
            self.logger.error(f"Failed to parse workflow {filepath}: {e}")
            return

        for test_case in workflow.get('test_cases', []):
            if not isinstance(test_case, dict): continue
            self.logger.info(f"  - Running Test Case: {test_case.get('name', 'Unnamed')}")
            try:
                self._run_test_case_orchestrator(workflow, test_case)
            except Exception as e:
                self.logger.error(f"  - Unhandled exception in test case '{test_case.get('name')}': {e}")

    def _run_test_case_orchestrator(self, workflow: dict, test_case: dict):
        context_vars = workflow.get('variables', {}).copy()

        if 'auth_flow' in workflow:
            self.logger.info("  - Running authentication flow...")
            for step in workflow['auth_flow'].get('steps', []):
                response = self._execute_single_step(step, context_vars)
                # [فحص 2026-12 — C4] فشل حقيقي = لا استجابة أو 4xx/5xx (كان `if not response` يخلط بينهما)
                if not got_response(response) or response.status_code >= 400:
                    self.logger.error(f"  - Auth step '{step.get('step_id')}' failed. Aborting workflow.")
                    return
                self._extract_context(step, response, context_vars)

        iterator_config = test_case.get('iterator')
        if iterator_config:
            self._run_iterated_test_case(workflow, test_case, context_vars, iterator_config)
        else:
            self._run_single_test_case(workflow, test_case, context_vars)

    def _run_iterated_test_case(self, workflow: dict, test_case: dict, context_vars: dict, iterator_config: dict):
        source_type = iterator_config.get('type')
        source_data = []

        if source_type == 'discovered_urls':
            source_data = list(self.context.get_shared_data('urls_found', set()))
        elif source_type == 'discovered_forms':
            source_data = [f['url'] for f in self.context.get_shared_data('forms_found', [])]

        if not source_data:
            self.logger.info(f"  - Iterator source '{source_type}' is empty. Skipping.")
            return

        self.logger.info(f"  - Iterating '{test_case.get('name')}' over {len(source_data)} items.")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = []
            for item in source_data:
                if iterator_config.get('filter_regex') and not re.search(iterator_config['filter_regex'], item):
                    continue

                iter_context = context_vars.copy()
                iter_context['ITERATOR_ITEM'] = item

                # [إصلاح 1] إضافة تأخير بسيط قبل رمي المهمة للـ ThreadPool
                if self.polite_delay > 0:
                    time.sleep(self.polite_delay)

                futures.append(executor.submit(self._run_single_test_case, workflow, test_case, iter_context))

            for future in as_completed(futures):
                pass

    def _run_single_test_case(self, workflow: dict, test_case: dict, context_vars: dict):
        if not self._run_prerequisite_steps(workflow, test_case, context_vars):
            return

        target_step_id = test_case.get('target_step')
        target_step = next((s for s in workflow.get('steps', []) if s.get('step_id') == target_step_id), None)

        if not target_step:
            self.logger.error(f"  - Target step '{target_step_id}' not found. Aborting.")
            return

        mutations = test_case.get('mutations', {})

        # [إصلاح 3] جلب الاستجابة الأصلية (response2) قبل تطبيق الطفرات للمقارنة
        original_response = None
        if mutations:
            original_response = self._execute_single_step(target_step, context_vars)

        if not mutations:
            response = self._execute_single_step(target_step, context_vars)
            if got_response(response) and self._check_assertion(response, None, test_case.get('assertion')):
                self._report_vulnerability(workflow, test_case, "N/A", "N/A")
            return

        for param, values in mutations.items():
            for value in values:
                # [إصلاح 3] تمرير الاستجابة الأصلية للـ assertion
                response = self._execute_mutated_step(target_step, param, value, context_vars)
                if got_response(response) and self._check_assertion(response, original_response, test_case.get('assertion')):
                    self._report_vulnerability(workflow, test_case, param, value)
                    return

    def _run_prerequisite_steps(self, workflow: dict, test_case: dict, context_vars: dict) -> bool:
        prereq_ids = test_case.get("prerequisites", [])
        steps_to_run = [s for sid in prereq_ids for s in workflow.get('steps', []) if s.get('step_id') == sid]

        for step in steps_to_run:
            response = self._execute_single_step(step, context_vars)
            if not got_response(response) or response.status_code >= 400:
                self.logger.debug(f"  - Prerequisite step '{step.get('step_id')}' failed.")
                return False
            self._extract_context(step, response, context_vars)
        return True

    def _execute_mutated_step(self, step: dict, param: str, value: Any, context_vars: dict):
        mutated_request = self._mutate_request(step.get('request', {}), param, value, context_vars)
        return self._execute_request(mutated_request, context_vars)

    def _execute_single_step(self, step: dict, context_vars: dict):
        return self._execute_request(step.get('request', {}), context_vars)

    def _execute_request(self, req: dict, context_vars: dict):
        req = self._substitute_context_variables(req, context_vars)
        target_url = urljoin(self.context.target_url, req.get('path', '/'))

        # [إصلاح 4] دعم مبدئي للـ files (multipart/form-data) إذا تم تعريفه في الـ JSON
        # نتوقع أن يكون req['files'] قاموساً { 'fieldname': 'filepath' }
        files_to_upload = None
        if 'files' in req:
            files_to_upload = {}
            for field, path in req['files'].items():
                if os.path.exists(path):
                    # نفتح الملف كـ Binary ونتركه مفتوحاً أثناء الطلب
                    # تحذير: في بيئة الإنتاج، يجب إدارة إغلاق الملفات (with open) بشكل أفضل
                    files_to_upload[field] = open(path, 'rb')

        response = self.context.make_request(
            req.get('method', 'GET'),
            target_url,
            headers=req.get('headers'),
            json=req.get('json_body'),
            data=req.get('data'),
            params=req.get('params'),
            files=files_to_upload
        )

        # إغلاق الملفات بعد الطلب
        if files_to_upload:
            for f in files_to_upload.values(): f.close()

        return response

    def _mutate_request(self, original_req: dict, param: str, value: Any, context_vars: dict) -> dict:
        mutated = self._substitute_context_variables(deepcopy(original_req), context_vars)

        if param == 'path':
            mutated['path'] = value
        elif 'params' in mutated and param in mutated['params']:
            mutated['params'][param] = value
        elif 'json_body' in mutated and param in mutated.get('json_body', {}):
            mutated['json_body'][param] = value
        elif 'data' in mutated and param in mutated.get('data', {}):
            mutated['data'][param] = value

        self.logger.debug(f"  - Mutated '{param}' to: '{str(value)[:20]}'")
        return mutated

    def _substitute_context_variables(self, data: dict, context_vars: dict) -> dict:
        data_str = json.dumps(data)
        for key, val in context_vars.items():
            if isinstance(val, str):
                data_str = data_str.replace(f"{{{{{key}}}}}", val)
            else:
                data_str = data_str.replace(f"\"{{{{{key}}}}}\"", str(val))
                data_str = data_str.replace(f"{{{{{key}}}}}", str(val))

        return json.loads(data_str)

    def _extract_context(self, step: dict, response: requests.Response, context_vars: dict):
        extractors = step.get('extractors', [])
        if not extractors or not response: return

        try:
            resp_json = response.json()
        except ValueError:
            resp_json = None

        for ext in extractors:
            var_name = ext.get('name')
            source = ext.get('source')  # 'json', 'regex', or 'header'
            query = ext.get('query')

            if not var_name or not query: continue

            if source == 'json' and resp_json:
                keys = query.split('.')
                val = resp_json
                for k in keys:
                    if isinstance(val, dict):
                        val = val.get(k)
                    else:
                        val = None; break
                if val: context_vars[var_name] = val

            elif source == 'regex':
                match = re.search(query, response.text)
                if match:
                    context_vars[var_name] = match.group(1) if len(match.groups()) > 0 else match.group(0)

            # [إصلاح 2] دعم استخراج المتغيرات من الرؤوس (Headers)
            elif source == 'header':
                header_val = response.headers.get(query)  # query هنا هو اسم الهيدر مثل 'Authorization'
                if header_val:
                    # بعض الهيدرز مثل Set-Cookie تحتاج معالجة، لكننا نأخذ القيمة كما هي للتبسيط
                    context_vars[var_name] = header_val

    def _check_assertion(self, response1: Optional[requests.Response], response2: Optional[requests.Response],
                         assertion: dict) -> bool:
        if not assertion or not response1: return False

        a_type = assertion.get('type')
        a_value = assertion.get('value')
        is_vulnerable = False

        try:
            if a_type == 'status_code_is':
                is_vulnerable = response1.status_code == int(a_value)
            elif a_type == 'status_code_is_not':
                is_vulnerable = response1.status_code != int(a_value)
            elif a_type == 'body_contains':
                is_vulnerable = str(a_value) in response1.text
            elif a_type == 'body_contains_any':
                is_vulnerable = isinstance(a_value, list) and any(str(v) in response1.text for v in a_value)

            # [إصلاح 3] المقارنة تعمل الآن بشكل صحيح بفضل تمرير original_response (response2)
            elif a_type == 'compare_responses' and response2:
                check = assertion.get('check')
                threshold = float(assertion.get('threshold', 0.95))
                if check == 'content_is_similar':
                    is_vulnerable = SequenceMatcher(None, response1.text, response2.text).ratio() >= threshold
                elif check == 'content_is_different':
                    is_vulnerable = SequenceMatcher(None, response1.text, response2.text).ratio() < threshold

        except Exception as e:
            self.logger.debug(f"  - Assertion check failed: {e}")
            return False

        log_msg = f"  - Assertion {'PASSED (Vuln Found)' if is_vulnerable else 'FAILED (Safe)'}: {a_type}"
        self.logger.warning(log_msg) if is_vulnerable else self.logger.debug(log_msg)
        return is_vulnerable

    def _report_vulnerability(self, workflow: dict, test_case: dict, param: str, value: Any):
        assertion = test_case.get('assertion', {})
        self.context.add_vulnerability(
            name=f"Business Logic Flaw: {test_case.get('name')}",
            severity=test_case.get('severity', "High"),
            description=test_case.get('description',
                                      'A business logic flaw was detected through automated workflow execution.'),
            cwe=test_case.get('cwe', "CWE-840"),
            remediation=test_case.get('remediation', 'Review business logic and implement proper state verification.'),
            evidence={
                'workflow_file': workflow.get('name', 'Unknown Workflow'),
                'test_case': test_case.get('name'),
                'mutated_parameter': param,
                'mutated_value': str(value),
                'assertion_passed': f"{assertion.get('type')}"
            }
        )