# /scanner/modules/SSRFModule.py

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint, is_critical_route_active_test_allowed


class SSRFModule(ScannerModule):
    """
    [V5 — بعد فحص 2026-12]
    - [نتيجة الفحص C5] توحيد أنواع الحمولات: كانت أنواع payloads.json (oob-http،
      blind-interaction، metadata-service) لا تطابق ما تعالجه الوحدة (oob/inband/...)
      فلم تُرسل أي حزمة SSRF إطلاقاً. الآن: تطبيع الأسماء المستعارة + ملف حمولات موحد.
    - دعم حقول JSON وPOST وGET، وكشف In-Band وTime-Based وOOB (interactsh حقيقي).
    """
    PHASE = 4

    # [فحص C5] أسماء مستعارة: أي نوع في payloads.json يُطبع إلى أحد الأنواع المعالجة
    TYPE_ALIASES = {
        'oob-http': 'oob',
        'oob-dns': 'oob',
        'blind-interaction': 'inband',
        'metadata-service': 'inband',
        'inband': 'inband',
        'oob': 'oob',
        'time-based': 'time-based',
    }

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 10))

        # كلمات مفتاحية في أسماء البارامترات تشير غالباً لاستقبال رابط
        self.url_like_params = re.compile(
            r'url|uri|link|href|src|endpoint|redirect|domain|host|path|site|return|next|webhook|callback', re.I)

        self.inband_signatures = {
            'localhost_ssh': re.compile(r'SSH-\d\.\d-OpenSSH', re.I),
            'etc_passwd': re.compile(r'root:x:0:0:'),
            'aws_metadata': re.compile(r'ami-id|instance-id|local-hostname', re.I),
            'gcp_metadata': re.compile(r'metadata-flavor: google', re.I)
        }

    def run(self):
        self.logger.info("Starting Server-Side Request Forgery (SSRF) module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._inventory_url_inputs()
            return

        all_ssrf_payloads = self.context.payloads.get('ssrf', [])
        if not all_ssrf_payloads:
            self.logger.warning("No SSRF payloads found. Skipping.")
            return

        injection_points = self._collect_ssrf_points()
        if not injection_points:
            self.logger.info("No parameters matching URL/Path keywords found. Skipping SSRF.")
            return

        self.logger.info(f"Testing {len(injection_points)} highly suspicious points for SSRF...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_ssrf_on_point, point, all_ssrf_payloads): point for point in
                               injection_points}

            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing SSRF point: {e}")

        self.logger.info("SSRF module finished.")


    def _inventory_url_inputs(self):
        """Discover URL-fetch inputs and verify with an operator-configured OAST canary only."""
        points = self._collect_ssrf_points()
        inventory = []
        seen = set()
        manager = self.context.oob_manager
        callback_enabled = bool(manager and getattr(manager, "enabled", False))

        for point in points:
            key = (
                str(point.get("url", "")),
                str(point.get("method", "get")).upper(),
                str(point.get("param", "")),
            )
            if key in seen:
                continue
            seen.add(key)
            inventory.append({
                "url": key[0],
                "method": key[1],
                "parameter": key[2],
                "candidate_only": True,
                "oast_probe_sent": False,
                "oast_callback_received": False,
            })

            if not callback_enabled or self.context.remaining_scan_seconds <= 0:
                continue
            if not is_critical_route_active_test_allowed(key[0], getattr(self.context, "options", {})):
                inventory[-1]["skip_reason"] = "critical_route_requires_separate_operator_approval"
                continue
            method_name = str(point.get("method", "get")).lower()
            if method_name not in {"get", "post"}:
                continue
            if method_name == "post":
                context = point.get("context", {}) or {}
                if not is_read_only_assessment_endpoint(
                    point.get("url", ""),
                    context,
                    ("fetch", "download", "parse", "analyze", "render"),
                ):
                    inventory[-1]["skip_reason"] = "POST endpoint lacks a read-only query/preview contract"
                    continue
                point.setdefault("context", {})["assessment_read_only"] = True

            interaction_id, host = manager.generate_payload_url(
                prefix="ssrf-canary",
                param=str(point.get("param", "url")),
            )
            if interaction_id == "oob-disabled" or not host:
                continue

            callback_url = f"https://{host}/"
            response, test_url = self._send_payload(point, callback_url)
            inventory[-1]["oast_probe_sent"] = True
            inventory[-1]["probe_status"] = (
                response.status_code if got_response(response) else None
            )

            if manager.check_interaction(interaction_id):
                inventory[-1]["oast_callback_received"] = True
                self.context.add_vulnerability(
                    name="Server-Side Request Forgery (External Callback Confirmed)",
                    severity="High",
                    description=(
                        f"The URL-like input '{point.get('param')}' caused a server-originated "
                        "request to the scanner's configured interaction endpoint. The proof used "
                        "an operator-owned OAST canary only; no private or metadata address was contacted."
                    ),
                    cwe="CWE-918",
                    remediation=(
                        "Apply destination allowlists after DNS resolution, pin approved addresses, "
                        "block private/special-use ranges, and revalidate every redirect destination."
                    ),
                    evidence={
                        "url": test_url,
                        "method": method_name.upper(),
                        "parameter": point.get("param"),
                        "probe_type": "operator_configured_oast_canary",
                        "callback_received": True,
                        "internal_destination_accessed": False,
                        "metadata_service_accessed": False,
                    },
                    confidence=0.95,
                )

        self.context.set_shared_data("ssrf_input_inventory", inventory)
        self.logger.info(
            "Adaptive SSRF assessment completed: %s URL-like inputs; OAST enabled=%s.",
            len(inventory), callback_enabled,
        )

    @staticmethod
    def _is_read_only_fetch_route(url: str) -> bool:
        return is_read_only_assessment_endpoint(
            url,
            {},
            ("fetch", "download", "parse", "analyze", "render"),
        )

    def _collect_ssrf_points(self) -> List[Dict[str, Any]]:
        """Use the shared typed input map so query, form and JSON locations remain accurate."""
        points = []
        seen = set()
        for point in self._collect_injection_points():
            name = str(point.get("param", ""))
            field = point.get("context", {}).get("field", {})
            description = (
                str(field.get("description", "")) if isinstance(field, dict) else ""
            )
            schema_type = (
                str(field.get("type", "")).lower() if isinstance(field, dict) else ""
            )
            schema_format = (
                str(field.get("format", "")).lower() if isinstance(field, dict) else ""
            )
            value_hint = (
                str(field.get("value", "")) if isinstance(field, dict) else ""
            )
            url_schema = (
                schema_type in {"url", "uri"}
                or schema_format in {"uri", "url", "uri-reference"}
                or bool(re.match(r"(?i)^https?://", value_hint.strip()))
            )
            if (
                not url_schema
                and not self.url_like_params.search(name)
                and not self.url_like_params.search(description)
            ):
                continue
            method = str(point.get("method", "get")).lower()
            location = str(point.get("input_location", "query")).lower()
            if method not in {"get", "post"} or location not in {"query", "body"}:
                continue
            key = (
                str(point.get("url", "")),
                method,
                name,
                location,
            )
            if key in seen:
                continue
            seen.add(key)
            points.append(point)
        return points

    def _test_ssrf_on_point(self, point: Dict[str, Any], payloads: List[Dict]):
        baseline_latency = None
        base_resp, _ = self._send_payload(point, self._baseline_value(point))  # خط أساس للمقارنة
        baseline_text = base_resp.text if got_response(base_resp) else ''

        for p_data in payloads:
            # [فحص C5] تطبيع النوع — الحمولات غير المعروفة تُسجل وتُتخطى بأمانة
            raw_type = p_data.get('type', 'inband')
            payload_type = self.TYPE_ALIASES.get(raw_type)
            if payload_type is None:
                self.logger.debug(f"SSRF payload type '{raw_type}' not recognized; skipping.")
                continue
            payload_value = p_data.get('value', '')

            # --- 1. الكشف خارج النطاق (OOB عبر interactsh) ---
            if payload_type == 'oob':
                oob_manager = getattr(self.context, "oob_manager", None)
                # Do not send the disabled-manager sentinel to the target. A missing
                # or unverified OAST client must produce a truthful skipped state.
                if oob_manager is None or getattr(oob_manager, "enabled", False) is not True:
                    continue

                interaction_id, final_payload = oob_manager.generate_payload_url(
                    prefix="ssrf", param=point['param'], base_payload=payload_value
                )
                if (
                    not interaction_id
                    or interaction_id == "oob-disabled"
                    or not final_payload
                    or "oob-disabled.invalid" in str(final_payload)
                ):
                    continue

                self._send_payload(point, final_payload)
                time.sleep(3)

                if oob_manager.check_interaction(interaction_id):
                    self._report_vulnerability(
                        name="Server-Side Request Forgery (OOB/Blind Confirmed)",
                        severity="High",
                        description=(
                            f"The parameter '{point['param']}' caused a server-side "
                            "request to the controlled OAST host."
                        ),
                        point=point, payload=final_payload,
                        proof=f"Received interaction for unique ID: {interaction_id}"
                    )
                    return

            # --- 2. الكشف الداخلي (In-Band) ---
            elif payload_type == 'inband':
                response, test_url = self._send_payload(point, payload_value)

                if got_response(response) and response.text:
                    for sig_name, regex in self.inband_signatures.items():
                        if regex.search(response.text) and not regex.search(baseline_text):
                            self._report_vulnerability(
                                name="Server-Side Request Forgery (In-Band Confirmed)",
                                severity="Critical",
                                description=f"The parameter '{point['param']}' successfully retrieved the internal resource '{payload_value}'.",
                                point=point, payload=payload_value,
                                proof=f"Response matched signature for internal data ({sig_name})."
                            )
                            return

            # --- 3. الكشف المعتمد على الوقت ---
            elif payload_type == 'time-based':
                if baseline_latency is None:
                    start_time = time.time()
                    resp, _ = self._send_payload(point, "http://localhost:65535")
                    baseline_latency = time.time() - start_time if got_response(resp) else 0.5

                start_time = time.time()
                response, test_url = self._send_payload(point, payload_value)
                duration = time.time() - start_time

                if duration > (baseline_latency + 2):
                    self._report_vulnerability(
                        name="Potential SSRF (Time-Based Port Discovery)",
                        severity="High",
                        description=f"The response time varied significantly when targeting internal port {payload_value}.",
                        point=point, payload=payload_value,
                        proof=f"Request took {duration:.2f}s (Baseline was {baseline_latency:.2f}s)."
                    )
                    return

    def _report_vulnerability(self, name: str, severity: str, description: str, point: dict, payload: str, proof: str):
        self.context.add_vulnerability(
            name=name, severity=severity, description=description, cwe="CWE-918",
            remediation="Implement a strict allowlist for URLs/Domains. Disable unused URI schemas. Never trust user input to construct network requests.",
            evidence={
                'url': point['url'],
                'method': point['method'].upper(),
                'vulnerable_parameter': point['param'],
                'payload_sent': payload,
                'proof_of_concept': proof
            }
        )
