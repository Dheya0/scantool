# /scanner/modules/LFIModule.py

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_critical_route_active_test_allowed


class LFIModule(ScannerModule):
    """
    [النسخة النهائية V4 — بعد فحص 2026-12]
    وحدة فحص ثغرات إدراج الملفات (LFI/RFI).
    - [نتيجة الفحص H1] محتوى "المتوقع" (root:x:0:0:، localhost...) يجب أن يكون جديداً
      بالنسبة للخط الأساس: صفحة تحتوي كلمة localhost طبيعياً لم تعد تُبلَّغ LFI وهمياً.
    - استقبال استجابات 4xx/5xx كأدلة عبر got_response.
    """
    PHASE = 4  # مرحلة الهجوم النشط

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 20))

        # رسائل خطأ تشير بقوة لاحتمالية ثغرة LFI/RFI (PHP & Java & ASP)
        self.error_signatures = [
            "failed to open stream: no such file or directory",
            "include(): failed opening",
            "require(): failed opening",
            "warning: file_get_contents",
            "java.io.FileNotFoundException",
            "System.IO.FileNotFoundException"
        ]

    def run(self):
        self.logger.info("Starting Local File Inclusion (LFI) module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_operator_canary_assessment()
            return

        all_lfi_payloads = self.context.payloads.get('lfi', [])
        if not all_lfi_payloads:
            self.logger.warning("No LFI payloads found. Skipping module.")
            return

        techs = self.context.get_shared_data('technologies', {})
        target_os = techs.get('os_type') or ('windows' if 'iis' in techs.get('webserver', '').lower() else None)

        payloads_to_test = self._filter_payloads_by_os(all_lfi_payloads, target_os)

        injection_points = self._collect_injection_points()
        if not injection_points:
            self.logger.info("No potential injection points found for LFI.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for LFI in parallel...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_point_for_lfi, point, payloads_to_test): point for point in
                               injection_points}

            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing LFI point: {e}")

        self.logger.info("LFI module finished.")

    @staticmethod
    def _valid_operator_canary_path(value: str) -> bool:
        value = str(value or "").strip()
        if not value or len(value) > 240 or "\x00" in value:
            return False
        normalized = value.replace("\\", "/").lower()
        segments = [part for part in normalized.split("/") if part]
        if ".." in segments:
            return False
        if not segments or not re.search(r"(?i)(?:esscan|canary)", segments[-1]):
            return False
        if set(segments).intersection({"etc", "proc", "sys", "root", "windows", "system32"}):
            return False
        return value.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", value))

    @staticmethod
    def _is_read_only_file_route(point: Dict[str, Any]) -> bool:
        method = str(point.get("method", "get")).lower()
        if method == "get":
            return True
        if method != "post":
            return False
        path = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(
            str(point.get("url", ""))
        ).path.lower()
        tokens = set(re.split(r"[/_.\-]+", path))
        mutating = {"create", "update", "delete", "remove", "upload", "submit", "save", "transfer"}
        read_only = {"preview", "render", "view", "read", "download", "parse"}
        return bool(tokens.intersection(read_only)) and not bool(tokens.intersection(mutating))

    def _run_operator_canary_assessment(self):
        """Confirm LFI only with a caller-provided canary file and known marker."""
        canary_path = getattr(self.context, "options", {}).get("lfi_canary_path")
        canary_marker = str(
            getattr(self.context, "options", {}).get("lfi_canary_marker", "ESSCAN_LFI_CANARY")
        )
        points = []
        for point in self._collect_injection_points():
            name = str(point.get("param", ""))
            field = (point.get("context", {}) or {}).get("field", {})
            field_type = (
                str(field.get("type", "")).lower() if isinstance(field, dict) else ""
            )
            field_format = (
                str(field.get("format", "")).lower() if isinstance(field, dict) else ""
            )
            file_like = bool(re.search(
                r"(?i)file|path|template|document|page|include|view|resource|filename",
                name,
            )) or field_format in {"file-path", "path"} or field_type == "file"
            method = str(point.get("method", "get")).lower()
            location = str(point.get("input_location", "query")).lower()
            if file_like and method in {"get", "post"} and location in {"query", "body", "path"}:
                if method == "post" and not self._is_read_only_file_route(point):
                    continue
                if method == "post":
                    point.setdefault("context", {})["assessment_read_only"] = True
                points.append(point)

        summary = {
            "mode": "operator_canary_only",
            "points_discovered": len(points),
            "points_tested": 0,
            "lfi_confirmed": 0,
            "operator_canary_configured": self._valid_operator_canary_path(canary_path),
            "arbitrary_system_file_access_attempted": False,
            "directory_traversal_catalog_used": False,
        }
        candidates = [
            {
                "url": point.get("url"),
                "method": str(point.get("method", "GET")).upper(),
                "parameter": point.get("param"),
                "input_location": point.get("input_location", "query"),
                "candidate_only": True,
                "file_read_probe_sent": False,
            }
            for point in points
        ]
        self.context.set_shared_data("lfi_input_inventory", candidates)

        if not summary["operator_canary_configured"]:
            self.context.set_shared_data("lfi_adaptive_summary", summary)
            self.logger.info(
                "LFI inputs inventoried; set lfi_canary_path and lfi_canary_marker for controlled confirmation."
            )
            return

        if not canary_marker or len(canary_marker) > 128:
            summary["operator_canary_configured"] = False
            summary["configuration_error"] = "invalid_canary_marker"
            self.context.set_shared_data("lfi_adaptive_summary", summary)
            return

        for point, item in zip(points[:20], candidates[:20]):
            if self.context.remaining_scan_seconds <= 0:
                break
            if not is_critical_route_active_test_allowed(str(point.get("url") or ""), getattr(self.context, "options", {})):
                item["skip_reason"] = "critical_route_requires_separate_operator_approval"
                continue
            baseline, _ = self._send_payload(point, self._baseline_value(point))
            if not got_response(baseline):
                continue
            baseline_body = str(baseline.text or "")
            response, test_url = self._send_payload(point, str(canary_path))
            if not got_response(response) or not response.text:
                continue
            summary["points_tested"] += 1
            observed_body = str(response.text or "")
            if canary_marker not in observed_body or canary_marker in baseline_body:
                continue

            summary["lfi_confirmed"] += 1
            item["file_read_probe_sent"] = True
            item["canary_marker_observed"] = True
            self.context.add_vulnerability(
                name="Local File Inclusion (Operator Canary Confirmed)",
                severity="High",
                description=(
                    "The application returned the unique marker from an operator-designated canary file. "
                    "The test did not read operating-system credential files or other arbitrary server files."
                ),
                cwe="CWE-98",
                remediation=(
                    "Do not pass client-controlled paths to file APIs. Map approved logical identifiers to "
                    "fixed server-side files and enforce canonical path containment."
                ),
                evidence={
                    "url": test_url,
                    "method": str(point.get("method", "GET")).upper(),
                    "parameter": point.get("param"),
                    "operator_canary_path": str(canary_path),
                    "canary_marker_observed": True,
                    "baseline_did_not_contain_marker": True,
                    "arbitrary_system_file_access_attempted": False,
                    "directory_traversal_catalog_used": False,
                },
                confidence=0.95,
            )

        self.context.set_shared_data("lfi_adaptive_summary", summary)
        self.logger.info("Adaptive LFI canary summary: %s", summary)

    def _filter_payloads_by_os(self, all_payloads: list, target_os: Optional[str]) -> list:
        """يقلل عدد الطلبات باختيار الحمولات المتوافقة مع الخادم."""
        if target_os:
            self.logger.info(f"Target OS inferred as '{target_os}'. Filtering LFI payloads.")
            return [p for p in all_payloads if not p.get('os') or p.get('os') == target_os]
        else:
            self.logger.info("No specific OS detected. Using all generic LFI payloads.")
            return all_payloads

    def _get_baseline_text(self, point: Dict) -> str:
        """[فحص 2026-12] نص الخط الأساس: نفس الطلب بقيمة بريئة (للمقارنة الفرقية)."""
        response, _ = self._send_payload(point, self._baseline_value(point))
        return (response.text if got_response(response) else '') or ''

    def _test_point_for_lfi(self, point: Dict, payloads: List[Dict]) -> bool:
        """
        يختبر نقطة حقن واحدة بحمولات متعددة. يتوقف عند أول اكتشاف للثغرة
        تجنباً لإرهاق الخادم أو تكرار الإبلاغ عن نفس البارامتر.
        """
        self.logger.debug(f"Testing LFI on param '{point['param']}' at '{point['url']}'")

        baseline_text = self._get_baseline_text(point).lower()

        for p_data in payloads:
            payload_value = p_data.get('value')
            expected_content = (p_data.get('expected') or '').lower()

            response, test_url = self._send_payload(point, payload_value)

            if not got_response(response) or not response.text:
                continue

            resp_text_lower = response.text.lower()

            # --- 1. الكشف القطعي (High Confidence): محتوى متوقع جديد عن الخط الأساس ---
            if expected_content and expected_content in resp_text_lower and expected_content not in baseline_text:
                self._report_vulnerability(
                    name="Local File Inclusion (Confirmed)",
                    severity="High",
                    description=f"The parameter '{point['param']}' is vulnerable to LFI. The payload '{payload_value}' successfully included a local file.",
                    cwe=p_data.get('cwe', "CWE-22"),
                    remediation="Sanitize user input. Avoid passing raw user input to filesystem APIs. Use indirect object references (e.g., mapped IDs) instead of filenames.",
                    point=point,
                    url=test_url,
                    payload=payload_value,
                    proof=f"Found expected file content string '{expected_content}' in response (absent in baseline)."
                )
                return True

            # --- 2. الكشف الاستدلالي: خطأ نظام ملفات جديد عن الخط الأساس ---
            if not expected_content and any(sig in resp_text_lower for sig in self.error_signatures) \
                    and not any(sig in baseline_text for sig in self.error_signatures):
                self._report_vulnerability(
                    name="Potential LFI (Error Revealed)",
                    severity="Medium",
                    description=f"The application returned a revealing file system error when testing '{point['param']}' with an LFI payload.",
                    cwe="CWE-22",
                    remediation="Disable display_errors in production. Validate input strictly against an allowlist.",
                    point=point,
                    url=test_url,
                    payload=payload_value,
                    proof="Response contained a filesystem inclusion error message (absent in baseline)."
                )
                return True

        return False

    def _report_vulnerability(self, name: str, severity: str, description: str, cwe: str, remediation: str, point: dict,
                              url: str, payload: str, proof: str):
        """دالة مساعدة لإرسال التقرير إلى ScanContext بشكل نظيف."""
        self.context.add_vulnerability(
            name=name,
            severity=severity,
            description=description,
            cwe=cwe,
            remediation=remediation,
            evidence={
                'url': url,
                'method': point['method'].upper(),
                'parameter': point['param'],
                'payload': payload,
                'proof_of_concept': proof
            }
        )
