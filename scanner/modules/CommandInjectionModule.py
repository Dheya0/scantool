# /scanner/modules/CommandInjectionModule.py

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment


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
        """Inventory command-like fields without sending executable strings."""
        pattern = re.compile(
            r"(?:^|_)(?:cmd|command|shell|exec|process|program|script|ping|diagnostic|argument)(?:$|_)",
            re.I,
        )
        candidates = []
        seen = set()
        for point in self._collect_injection_points():
            name = str(point.get("param", ""))
            if not pattern.search(name):
                continue
            key = (str(point.get("url", "")), str(point.get("method", "GET")).upper(), name)
            if key in seen:
                continue
            seen.add(key)
            candidates.append({
                "url": key[0], "method": key[1], "parameter": name,
                "candidate_only": True, "probe_sent": False,
            })

        self.context.set_shared_data("command_execution_input_inventory", candidates)
        for item in candidates[:30]:
            self.context.add_vulnerability(
                name="Potential Command Execution Input Surface",
                severity="Info",
                description=(
                    f"The input '{item['parameter']}' has command/process-related naming. "
                    "This is an inventory clue only; no command, shell, execution delay, or callback was attempted."
                ),
                cwe="CWE-78",
                remediation=(
                    "Review server-side data flow and ensure process invocation uses fixed "
                    "executables, argument arrays, and strict input validation."
                ),
                evidence={
                    "url": item["url"],
                    "method": item["method"],
                    "parameter": item["parameter"],
                    "discovery": "input_name_heuristic",
                    "candidate_only": True,
                    "command_execution_attempted": False,
                    "time_delay_probe_attempted": False,
                    "oast_callback_attempted": False,
                },
                confidence=0.25,
            )

        self.logger.info(
            "Non-destructive command-execution inventory completed: %s candidate inputs; no payloads sent.",
            len(candidates),
        )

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
