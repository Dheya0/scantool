"""Signature-independent, bounded behavioral differential discovery.

This module looks for application behavior that changes materially when an
observed input is varied. It does not require a vulnerability name, CWE, rule,
or exploit-payload corpus. Its output is an unclassified candidate, never an
automatic claim that an unknown vulnerability has been proved.
"""

import hashlib
import json
import logging
import math
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

from ..base_module import ScannerModule


class AdaptiveBehaviorModule(ScannerModule):
    PHASE = 4

    MAX_POINTS = 30
    MAX_REQUESTS = 120
    MAX_BODY_CHARS = 24000
    MIN_ANOMALY_SCORE = 0.34
    MAX_BASELINE_NOISE = 0.30

    _SAFE_METHODS = {"get", "head", "options"}
    _SENSITIVE_PARTS = (
        "password", "passwd", "secret", "token", "csrf", "session",
        "authorization", "credential", "apikey", "privatekey", "signature",
    )

    def run(self):
        options = self.context.options
        if options.get("adaptive_discovery", True) is False:
            self.logger.info("Adaptive behavior discovery disabled by scan options.")
            return

        summary = {
            "engine": "adaptive_response_differential",
            "signature_independent": True,
            "input_points_found": 0,
            "input_points_tested": 0,
            "probes_sent": 0,
            "candidate_count": 0,
            "skipped_sensitive": 0,
            "skipped_stateful": 0,
            "skipped_out_of_scope": 0,
            "unstable_baselines": 0,
            "request_budget": self.MAX_REQUESTS,
            "browser_network_observations": len(self.context.get_shared_data("browser_network_observations", []) or []),
            "browser_dom_transitions": len(self.context.get_shared_data("browser_dom_transitions", []) or []),
            "browser_derived_form_inputs": sum(
                len(item.get("inputs", []))
                for item in (self.context.get_shared_data("forms_found", []) or [])
                if isinstance(item, dict) and item.get("source") == "browser_network"
            ),
        }

        points = self._collect_injection_points()
        points = sorted(
            points,
            key=lambda item: (
                str(item.get("url", "")),
                str(item.get("method", "")).lower(),
                str(item.get("param", "")),
                str(item.get("input_location", "")),
            ),
        )
        summary["input_points_found"] = len(points)

        allowed_methods = set(self._SAFE_METHODS)
        if options.get("behavioral_allow_stateful_methods", False):
            configured = options.get("behavioral_allowed_methods") or ["post", "put", "patch"]
            allowed_methods.update(
                str(method).strip().lower()
                for method in configured
                if str(method).strip().lower() in {"post", "put", "patch", "delete"}
            )

        request_count = 0
        for point in points[: self.MAX_POINTS]:
            if request_count >= self.MAX_REQUESTS:
                break
            if self.context.remaining_scan_seconds <= 0:
                break

            method = str(point.get("method", "get")).lower()
            if method not in allowed_methods:
                summary["skipped_stateful"] += 1
                continue

            parameter = str(point.get("param", ""))
            location = str(point.get("input_location", "query")).lower()
            if self._is_sensitive_input(parameter, location):
                summary["skipped_sensitive"] += 1
                continue

            url = str(point.get("url", ""))
            if not url or not self.context.is_in_scope(url):
                summary["skipped_out_of_scope"] += 1
                continue

            baseline_value = self._raw_baseline_value(point)
            probes = self._generate_probes(baseline_value)
            if not probes:
                continue
            if request_count + 2 + len(probes) > self.MAX_REQUESTS:
                break

            baseline_response, _ = self._send_payload(point, baseline_value)
            request_count += 1
            control_response, _ = self._send_payload(point, baseline_value)
            request_count += 1
            if baseline_response is None or control_response is None:
                continue

            baseline = self._profile(baseline_response)
            control = self._profile(control_response)
            baseline_noise, _ = self._distance(baseline, control)
            if baseline_noise >= self.MAX_BASELINE_NOISE:
                summary["unstable_baselines"] += 1
                continue

            summary["input_points_tested"] += 1
            threshold = max(self.MIN_ANOMALY_SCORE, baseline_noise + 0.15)
            anomalies = []

            for probe_kind, probe_value in probes:
                if request_count >= self.MAX_REQUESTS:
                    break
                if self.context.remaining_scan_seconds <= 0:
                    break

                response, _ = self._send_payload(point, probe_value)
                request_count += 1
                summary["probes_sent"] += 1
                if response is None:
                    continue

                observed = self._profile(response)
                score, signals = self._distance(baseline, observed)
                if score < threshold:
                    continue

                anomalies.append({
                    "probe_kind": probe_kind,
                    "probe_value": self._safe_probe_label(probe_value),
                    "score": round(score, 3),
                    "signals": signals,
                    "probe_status": observed["status"],
                    "probe_length": observed["length"],
                    "probe_hash": observed["body_hash"],
                })

            if anomalies:
                summary["candidate_count"] += 1
                best = max(anomalies, key=lambda item: item["score"])
                self._report_candidate(
                    point=point,
                    baseline=baseline,
                    baseline_noise=baseline_noise,
                    threshold=threshold,
                    anomaly=best,
                    anomaly_count=len(anomalies),
                )

        summary["requests_sent"] = request_count
        summary["input_points_truncated"] = max(0, len(points) - self.MAX_POINTS)
        self.context.set_shared_data("adaptive_behavior_summary", summary)
        self.logger.info("Adaptive behavioral discovery summary: %s", summary)

    @classmethod
    def _is_sensitive_input(cls, name, location):
        if location == "cookie":
            return True
        normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
        return any(part in normalized for part in cls._SENSITIVE_PARTS)

    def _raw_baseline_value(self, point):
        context = point.get("context", {})
        if point.get("input_location") == "body" and point.get("body_kind") == "json":
            path = context.get("json_path") or point.get("json_path") or []
            value = self._get_nested_value(context.get("body_template", {}), path)
            if value != "":
                return value
            field = context.get("field", {})
            return field.get("value", "") if isinstance(field, dict) else ""
        return self._baseline_value(point)

    @staticmethod
    def _shape_preserving_string(value):
        output = []
        for character in value:
            if character.islower():
                output.append("q" if character == "x" else "x")
            elif character.isupper():
                output.append("Q" if character == "X" else "X")
            elif character.isdigit():
                output.append("3" if character == "7" else "7")
            else:
                output.append(character)
        return "".join(output)

    @classmethod
    def _generate_probes(cls, value):
        """Create low-impact mutations from the observed type and shape, not payload lists."""
        candidates = []
        if isinstance(value, bool):
            candidates = [("type_preserving_toggle", not value)]
        elif isinstance(value, int):
            candidates = [("numeric_neighbor", value + 1), ("numeric_boundary", 0)]
        elif isinstance(value, float) and math.isfinite(value):
            candidates = [("numeric_neighbor", value + 0.5), ("numeric_boundary", 0.0)]
        elif isinstance(value, str):
            if len(value) > 128:
                return []
            if value:
                candidates = [
                    ("shape_preserving_substitution", cls._shape_preserving_string(value)),
                    ("empty_boundary", ""),
                ]
            else:
                candidates = [("empty_to_text", "x"), ("empty_to_numeric_text", "0")]
        elif value is None:
            candidates = [("null_to_text", "x")]
        else:
            return []

        unique = []
        for kind, candidate in candidates:
            if candidate != value and all(candidate != item[1] for item in unique):
                unique.append((kind, candidate))
            if len(unique) >= 2:
                break
        return unique

    @staticmethod
    def _safe_probe_label(value):
        """Store a reproducible digest rather than echoing real application data."""
        serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        encoded = serialized.encode("utf-8", "replace")
        return {
            "value_type": type(value).__name__,
            "length": len(encoded),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }

    @classmethod
    def _json_shape(cls, value, prefix="", output=None):
        if output is None:
            output = []
        if len(output) >= 80:
            return output
        if isinstance(value, dict):
            output.append((prefix or "$", "object"))
            for key in sorted(value)[:40]:
                child = f"{prefix}.{key}" if prefix else str(key)
                cls._json_shape(value[key], child, output)
        elif isinstance(value, list):
            output.append((prefix or "$", "array"))
            if value:
                cls._json_shape(value[0], f"{prefix}[0]", output)
        else:
            output.append((prefix or "$", type(value).__name__))
        return output

    @classmethod
    def _profile(cls, response):
        headers = getattr(response, "headers", {}) or {}
        body = str(getattr(response, "text", "") or "")[: cls.MAX_BODY_CHARS]
        normalized = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
            "<uuid>", body, flags=re.I,
        )
        normalized = re.sub(
            r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", "<timestamp>", normalized
        )
        normalized = re.sub(r"\b\d{10,}\b", "<long-number>", normalized)

        json_shape = []
        try:
            json_shape = cls._json_shape(json.loads(body))
        except (TypeError, ValueError):
            pass

        location = str(headers.get("Location", "") or "")
        if location:
            parsed = urlparse(location)
            location = parsed.path or location
        content_type = str(headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
        return {
            "status": int(getattr(response, "status_code", 0) or 0),
            "location": location,
            "content_type": content_type,
            "json_shape": tuple(json_shape),
            "body": normalized,
            "length": len(body),
            "body_hash": hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest(),
        }

    @staticmethod
    def _distance(left, right):
        score = 0.0
        signals = []
        if left["status"] != right["status"]:
            score += 0.48
            signals.append("status_transition")
        if left["location"] != right["location"]:
            score += 0.18
            signals.append("redirect_target_change")
        if left["content_type"] != right["content_type"]:
            score += 0.12
            signals.append("content_type_change")
        if left["json_shape"] != right["json_shape"] and (left["json_shape"] or right["json_shape"]):
            score += 0.28
            signals.append("json_contract_change")

        similarity = SequenceMatcher(
            None, left["body"], right["body"], autojunk=True
        ).ratio()
        if similarity < 0.95:
            score += min(0.30, (0.95 - similarity) * 0.65)
            signals.append("material_body_change")
        if similarity < 0.55:
            score += 0.12
            signals.append("large_body_divergence")

        max_length = max(left["length"], right["length"], 1)
        length_delta = abs(left["length"] - right["length"]) / max_length
        if length_delta > 0.60:
            score += 0.08
            signals.append("response_size_shift")

        return round(min(score, 1.0), 3), signals

    def _report_candidate(
        self, point, baseline, baseline_noise, threshold, anomaly, anomaly_count
    ):
        location = str(point.get("input_location", "query"))
        evidence = {
            "url": point.get("url"),
            "parameter": point.get("param"),
            "input_location": location,
            "input_discovery_source": point.get("context", {}).get("source", "crawler_or_api_discovery"),
            "method": str(point.get("method", "get")).upper(),
            "payload_sent": anomaly["probe_value"],
            "probe_kind": anomaly["probe_kind"],
            "baseline_status": baseline["status"],
            "probe_status": anomaly["probe_status"],
            "baseline_length": baseline["length"],
            "probe_length": anomaly["probe_length"],
            "baseline_response": baseline["body_hash"],
            "probe_response": anomaly["probe_hash"],
            "comparison": {
                "algorithm": "bounded_response_feature_distance",
                "anomaly_score": anomaly["score"],
                "minimum_score": round(threshold, 3),
                "baseline_noise": round(baseline_noise, 3),
                "signals": anomaly["signals"],
                "distinct_probe_variations": anomaly_count,
            },
            "finding_type": "unclassified_behavioral_candidate",
            "candidate_only": True,
        }
        self.context.add_vulnerability(
            name="Unclassified Application Behavior Anomaly",
            severity="Info",
            description=(
                "A bounded, non-signature-based input variation produced a response "
                "change beyond the repeated baseline variance. This is an exploratory "
                "candidate, not a confirmed vulnerability; validate the behavior and "
                "its security impact manually."
            ),
            cwe=None,
            remediation=(
                "Review the affected endpoint and input contract. Reproduce the observed "
                "difference with an authorized test account, then determine whether it "
                "changes authorization, data integrity, confidentiality, or availability."
            ),
            evidence=evidence,
            confidence=0.40,
        )
