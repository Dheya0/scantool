# /scanner/modules/CommandInjectionModule.py

import re
import time
import html
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint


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
        self.max_workers = int(self.context.options.get('thread_count', 20))

    def run(self):
        self.logger.info("Starting Command Injection module...")
        if is_safe_assessment(self.context.options):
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


    def _inventory_execution_inputs(self):
        """Perform output-only shell canaries; never run destructive commands or introduce delays."""
        command_name = re.compile(
            r"(?:^|_)(?:cmd|command|shell|exec|process|program|script|diagnostic|argument)(?:$|_)",
            re.I,
        )
        points = []
        for point in self._collect_injection_points():
            name = str(point.get("param", ""))
            if not command_name.search(name):
                continue
            method = str(point.get("method", "get")).lower()
            if method not in {"get", "post"}:
                continue
            if method == "post":
                point_context = point.get("context", {}) or {}
                if not is_read_only_assessment_endpoint(
                    point.get("url", ""),
                    point_context,
                    ("diagnostic", "preview", "validate", "search", "query"),
                ):
                    continue
                point.setdefault("context", {})["assessment_read_only"] = True
            points.append(point)

        summary = {
            "mode": "adaptive_output_canary",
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
            # No OS guess: test both harmless echo forms, then require two
            # independent markers before upgrading a result to confirmed.
            variants = (
                "; printf '%s' {marker}",
                "&& printf '%s' {marker}",
                "& echo {marker}",
                "&& echo {marker}",
            )

        for point in points[:12]:
            if self.context.remaining_scan_seconds <= 0:
                break
            # Never replay the application's captured command-like value: it could
            # itself be executable. Establish the baseline with a fixed inert token.
            baseline_value = "esscan"
            baseline, _ = self._send_payload(point, baseline_value)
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
                # A simple reflected parameter will contain the complete submitted
                # value. Remove raw, URL-encoded and HTML-escaped representations
                # before treating the standalone marker as command output.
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
