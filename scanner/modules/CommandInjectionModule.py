# /scanner/modules/CommandInjectionModule.py

import re
import time
import html
from urllib.parse import quote, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint, is_critical_route_active_test_allowed


class CommandInjectionModule(ScannerModule):
    """
    [V6 — بعد فحص 2026-12]
    - [نتيجة الفحص C10] الكشف الزمني يتطلب تأكيداً مزدوجاً: قياسان متأخران معاً
      قبل إعلان Critical — استجابة واحدة بطيئة (شبكة/كاش) لم تعد تكفي.
    - دعم ديناميكي لـ OOB (عبر مدير interactsh الحقيقي).
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 20))

    def run(self):
        self.logger.info("Starting Command Injection module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._inventory_execution_inputs()
            return

        all_cmd_payloads = self.context.payloads.get('command_injection', [])
        if not all_cmd_payloads:
            self.logger.warning("No Command Injection payloads found. Skipping.")
            return

        techs = self.context.get_shared_data('technologies', {})
        target_os = techs.get('os_type') or ('windows' if 'iis' in techs.get('webserver', '').lower() else None)
        payloads_to_test = self._filter_payloads_by_os(all_cmd_payloads, target_os)

        injection_points = self._collect_injection_points()
        if not injection_points:
            self.logger.info("No potential injection points found for Command Injection.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for Command Injection...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_point, point, payloads_to_test): point for point in
                               injection_points}
            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing command injection point: {e}")

        self.logger.info("Command Injection module finished.")


    @staticmethod
    def _is_execution_surface(point):
        """Infer process-execution inputs from schema semantics, descriptions and route context."""
        context = point.get("context", {}) or {}
        field = context.get("field", {})
        field = field if isinstance(field, dict) else {}
        operation = context.get("operation", {})
        operation = operation if isinstance(operation, dict) else {}

        strong_execution_terms = re.compile(
            r"(?i)\b(?:command|cmd|shell|exec(?:ute|ution)?|process|program|binary|"
            r"executable|argv|argument|terminal|interpreter|system\s+call|"
            r"spawn|subprocess|diagnostic|ping|traceroute|run\s+tool|invoke)\b"
            r"|(?:أمر|أوامر|تنفيذ|تشغيل|برنامج|طرفية|مفسر|معالج\s+أوامر|تشخيص)",
            re.UNICODE,
        )
        sensitive_terms = re.compile(
            r"(?i)\b(?:password|passwd|secret|token|session|authorization|credential|csrf|api.?key)\b"
        )
        name = str(point.get("param", ""))
        description = " ".join(str(value or "") for value in (
            field.get("description"),
            field.get("title"),
            field.get("format"),
            context.get("operation_summary"),
            operation.get("summary"),
            operation.get("description"),
        ))
        if sensitive_terms.search(name) or sensitive_terms.search(description):
            return False, []

        route_tokens = {
            token.casefold()
            for token in re.split(r"[/_.\-]+", urlparse(
                str(point.get("url", ""))
            ).path or "")
            if token
        }
        route_hints = {
            "command", "commands", "terminal", "shell", "process", "execute",
            "execution", "diagnostic", "diagnostics", "tools", "tool", "convert",
            "converter", "compile", "compiler", "render", "transform", "utility",
            "utilities", "ping", "trace", "تشخيص", "تحويل", "معالجة", "تنفيذ",
            "تشغيل", "أوامر", "برنامج", "أداة",
        }
        route_matches = sorted(route_tokens.intersection(route_hints))

        evidence = []
        if strong_execution_terms.search(name):
            evidence.append("input_name_semantics")
        if strong_execution_terms.search(description):
            evidence.append("schema_description_or_operation_semantics")
        if route_matches:
            evidence.extend(f"route_context:{item}" for item in route_matches)

        generic_input_names = {
            "input", "value", "target", "options", "option", "argument",
            "args", "tool", "task", "host", "address", "payload", "source",
            "program", "filetype", "format",
        }
        normalized_name = re.sub(r"[^a-z0-9_]", "", name.casefold())
        generic_name_match = normalized_name in generic_input_names
        if generic_name_match and (route_matches or strong_execution_terms.search(description)):
            evidence.append("contextual_generic_input_name")

        schema_type = str(field.get("type", "")).casefold()
        schema_format = str(field.get("format", "")).casefold()
        if schema_format in {"command", "shell", "executable", "program"}:
            evidence.append("execution_schema_format")
        if schema_type in {"command", "shell", "executable", "program"}:
            evidence.append("execution_schema_type")

        return bool(evidence), sorted(set(evidence))

    def _inventory_execution_inputs(self):
        """Perform output-only shell canaries on app-inferred process input surfaces."""
        points = []
        for point in self._collect_injection_points():
            if not is_critical_route_active_test_allowed(str(point.get("url") or ""), getattr(self.context, "options", {})):
                continue
            method = str(point.get("method", "get")).lower()
            if method not in {"get", "post"}:
                continue
            is_candidate, signals = self._is_execution_surface(point)
            if not is_candidate:
                continue

            if method == "post":
                point_context = point.get("context", {}) or {}
                if not is_read_only_assessment_endpoint(
                    point.get("url", ""),
                    point_context,
                    ("diagnostic", "preview", "validate", "search", "query", "ping", "health"),
                ):
                    continue
                point.setdefault("context", {})["assessment_read_only"] = True

            point.setdefault("context", {})["execution_surface_signals"] = signals
            points.append(point)

        summary = {
            "mode": "adaptive_output_canary",
            "candidate_selection": "field_schema_description_and_route_reasoning",
            "points_discovered": len(points),
            "points_tested": 0,
            "execution_confirmed": 0,
            "execution_candidates": 0,
            "destructive_commands_sent": False,
            "time_delay_probes_sent": False,
            "file_access_attempted": False,
        }

        technologies = self.context.get_shared_data("technologies", {}) or {}
        os_hint = str(technologies.get("os_type", "")).lower()
        if "windows" in os_hint:
            variants = ("& echo {marker}", "&& echo {marker}")
        elif os_hint in {"linux", "unix", "macos", "darwin"}:
            variants = ("; printf '%s' {marker}", "&& printf '%s' {marker}")
        else:
            variants = (
                "; printf '%s' {marker}",
                "&& printf '%s' {marker}",
                "& echo {marker}",
                "&& echo {marker}",
            )

        for point in points[:12]:
            if self.context.remaining_scan_seconds <= 0:
                break
            # Never replay the application's captured command-like value:
            # establish the baseline with a fixed inert token.
            baseline, _ = self._send_payload(point, "esscan")
            if not got_response(baseline):
                continue
            baseline_text = str(baseline.text or "")
            summary["points_tested"] += 1

            verified_markers = []
            for variant in variants:
                if self.context.remaining_scan_seconds <= 0:
                    break
                marker = "ESSCAN" + __import__("uuid").uuid4().hex[:12]
                probe = "esscan" + variant.format(marker=marker)
                response, test_url = self._send_payload(point, probe)
                if not got_response(response) or not response.text:
                    continue

                body = str(response.text or "")
                reflected_forms = (
                    probe,
                    quote(probe, safe=""),
                    html.escape(probe),
                )
                cleaned = body
                for reflected in reflected_forms:
                    cleaned = cleaned.replace(reflected, "")
                if marker in cleaned and marker not in baseline_text:
                    verified_markers.append({
                        "marker": marker,
                        "variant": "windows_echo" if "echo" in variant else "posix_printf",
                        "status": response.status_code,
                        "url": test_url,
                    })

            distinct_families = {item["variant"] for item in verified_markers}
            if verified_markers:
                summary["execution_candidates"] += 1
            if len(verified_markers) >= 2 and (
                len(distinct_families) >= 2 or len(variants) == 2
            ):
                summary["execution_confirmed"] += 1
                self.context.add_vulnerability(
                    name="OS Command Injection (Harmless Output Canaries Confirmed)",
                    severity="High",
                    description=(
                        "Two independent, non-destructive output canaries were evaluated by a "
                        "server-side command interpreter. The probes only emitted unique text; "
                        "they did not read files, change data, access the network, or introduce delays."
                    ),
                    cwe="CWE-78",
                    remediation=(
                        "Avoid shell command construction from user input. Use fixed executables "
                        "with argument arrays and strict allowlists; prefer native library APIs."
                    ),
                    evidence={
                        "url": point.get("url"),
                        "method": str(point.get("method", "GET")).upper(),
                        "parameter": point.get("param"),
                        "candidate_selection_signals": point.get("context", {}).get("execution_surface_signals", []),
                        "output_canaries": [
                            {
                                "marker": item["marker"],
                                "variant": item["variant"],
                                "status": item["status"],
                            }
                            for item in verified_markers[:4]
                        ],
                        "baseline_did_not_contain_markers": True,
                        "reflection_only_excluded": True,
                        "destructive_commands_sent": False,
                        "time_delay_probes_sent": False,
                        "file_access_attempted": False,
                        "network_callback_attempted": False,
                    },
                    confidence=0.90,
                )
            elif verified_markers:
                self.context.add_vulnerability(
                    name="Potential OS Command Injection (Output Canary Candidate)",
                    severity="Info",
                    description=(
                        "One harmless output canary appeared outside the reflected request value. "
                        "A second independent confirmation was not obtained, so this remains a candidate."
                    ),
                    cwe="CWE-78",
                    remediation="Review server-side process invocation and validate in an isolated test environment.",
                    evidence={
                        "url": point.get("url"),
                        "parameter": point.get("param"),
                        "candidate_selection_signals": point.get("context", {}).get("execution_surface_signals", []),
                        "markers": [item["marker"] for item in verified_markers],
                        "candidate_only": True,
                        "destructive_commands_sent": False,
                    },
                    confidence=0.45,
                )

        self.context.set_shared_data("command_execution_input_inventory", {
            "points": [
                {
                    "url": point.get("url"),
                    "method": str(point.get("method", "GET")).upper(),
                    "parameter": point.get("param"),
                    "candidate_selection_signals": point.get("context", {}).get("execution_surface_signals", []),
                }
                for point in points
            ],
            "summary": summary,
        })
        self.logger.info("Adaptive command-injection summary: %s", summary)

    def _filter_payloads_by_os(self, all_payloads: list, target_os: Optional[str]) -> list:
        if target_os:
            self.logger.info(f"Target OS inferred as '{target_os}'. Filtering payloads.")
            return [p for p in all_payloads if not p.get('os') or p.get('os') == target_os]
        else:
            self.logger.info("No specific OS detected. Using all Command Injection payloads.")
            return all_payloads

    def _test_point(self, point: Dict[str, Any], payloads: List[Dict]):
        self.logger.debug(f"Testing Command Injection on param '{point['param']}' at '{point['url']}'")

        baseline_latency = self._get_baseline_latency(point)
        if baseline_latency is None:
            return

        for p_data in payloads:
            if self._test_single_payload(point, p_data, baseline_latency):
                return

    def _get_baseline_latency(self, point: Dict[str, Any]) -> Optional[float]:
        """يحصل على زمن استجابة مرجعي بإرسال القيمة الأصلية/البريئة للبارامتر."""
        original_value = self._baseline_value(point) or '1'

        start_time = time.time()
        response, _ = self._send_payload(point, original_value)
        if not got_response(response):
            self.logger.warning(f"Failed to get baseline for param '{point['param']}'")
            return None
        return time.time() - start_time

    def _test_single_payload(self, point: Dict[str, Any], p_data: Dict, baseline_latency: float) -> bool:
        payload_type = p_data.get('type')
        payload_value = p_data['value']

        if payload_type == 'time-based':
            sleep_time_match = re.search(r'(sleep|ping\s+(-[nc])?)\s+(\d+)', payload_value)
            if sleep_time_match:
                sleep_time = int(sleep_time_match.group(3))

                # [فحص 2026-12 — C10] تأكيد مزدوج: يجب أن يتأخر القياسان معاً
                durations, test_url = [], point['url']
                for _ in range(2):
                    start_time = time.time()
                    response, test_url = self._send_payload(point, payload_value)
                    durations.append(time.time() - start_time)

                threshold = baseline_latency + sleep_time - 1.5
                if min(durations) >= threshold:
                    self._report_vulnerability(
                        "Command Injection (Time-Based Blind)",
                        point, p_data, test_url,
                        f"Response delayed in BOTH probes: {durations[0]:.2f}s, {durations[1]:.2f}s "
                        f"(baseline: {baseline_latency:.2f}s, sleep: {sleep_time}s)."
                    )
                    return True

        elif payload_type == 'oob':
            # [فحص 2026-12 — C3] التحقق الديناميكي من وجود OOB Manager (interactsh حقيقي)
            oob_manager = self.context.oob_manager
            if not oob_manager:
                return False

            interaction_id, oob_domain = oob_manager.generate_payload_url('cmd', point['param'])
            final_payload = payload_value.replace('{{oob_domain}}', oob_domain)

            response, test_url = self._send_payload(point, final_payload)

            # انتظار مرن قبل الاستطلاع (poll_for يضيف محاولاته الخاصة)
            time.sleep(4)

            if oob_manager.check_interaction(interaction_id):
                self._report_vulnerability(
                    "Command Injection (Out-of-Band)",
                    point, p_data, test_url,
                    f"Received an OOB interaction via DNS/HTTP for ID: {interaction_id}"
                )
                return True

        return False

    def _report_vulnerability(self, name: str, point: dict, p_data: dict, url: str, proof: str):
        self.context.add_vulnerability(
            name=name,
            severity="Critical",
            description="The application appears to execute system commands provided in user input, allowing full server control.",
            cwe=p_data.get('cwe', "CWE-78"),
            remediation="Never execute system commands by building strings with user-supplied input. Use language-specific, safe library functions that do not invoke a shell. Strictly validate all input.",
            evidence={
                'url': url,
                'method': point['method'].upper(),
                'parameter': point['param'],
                'payload_sent': p_data['value'],
                'proof_of_concept': proof
            }
        )
