"""Bounded, policy-gated active verification for scanner findings.

Verification plans are transient worker memory. They are never added to report
JSON, so original query values and other request context are not persisted.
Only registered strategies can emit verification traffic; generic replay is
intentionally unsupported.
"""
from __future__ import annotations

import copy
import hashlib
import html
import json
import re
import uuid
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import quote, urlsplit, urlunsplit

from .engine_contracts import verify_finding_evidence
from .finding_intelligence import build_response_reference
from .safe_assessment import (
    is_critical_route_active_test_allowed,
    is_critical_route_test_authorized,
    is_read_only_assessment_endpoint,
    is_stateful_request_target,
)

STATUSES = ("candidate", "verified", "rejected", "inconclusive", "not_tested")
_MAX_FINDINGS = 40
_MAX_REQUESTS = 120
_MAX_PARAMS = 30
_MAX_PARAM_VALUE = 256
_MAX_BODY_PROFILE = 24000

_SENSITIVE_PARAMETER = re.compile(
    r"(?i)(password|passwd|secret|token|session|auth|csrf|xsrf|api.?key|"
    r"credential|cookie|email|phone|address|ssn|otp|signature|command|shell|exec)"
)
_PARAMETER_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}$")
_DYNAMIC_UUID = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.I,
)


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8", "replace")
    return hashlib.sha256(encoded).hexdigest()


def _safe_endpoint(value: object) -> str:
    """Keep only an absolute HTTP(S) origin/path; never replay query values."""
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        return ""
    try:
        parsed = urlsplit(value.strip())
        scheme = parsed.scheme.casefold()
        host = parsed.hostname
        port = parsed.port
        if (
            scheme not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in parsed.path)
        ):
            return ""
    except (TypeError, ValueError):
        return ""
    if port == (443 if scheme == "https" else 80):
        port = None
    authority = host.encode("idna").decode("ascii").casefold().rstrip(".")
    if ":" in authority and not authority.startswith("["):
        authority = f"[{authority}]"
    if port is not None:
        authority = f"{authority}:{port}"
    path = parsed.path or "/"
    if not path.startswith("/") or len(path) > 2048:
        return ""
    return urlunsplit((scheme, authority, path, "", ""))


def _safe_read_only_metadata(value: object) -> dict:
    """Copy only schema semantics used by the read-only policy classifier."""
    if not isinstance(value, dict):
        return {}
    result = {}
    for key in ("read_only", "x-read-only"):
        if isinstance(value.get(key), bool):
            result[key] = value[key]
    for key in ("operation_type", "graphql_operation"):
        item = value.get(key)
        if isinstance(item, str) and len(item) <= 32:
            result[key] = item.casefold()
    for nested_name in ("operation", "field"):
        nested = value.get(nested_name)
        if not isinstance(nested, dict):
            continue
        clean = {}
        for key in ("read_only", "x-read-only"):
            if isinstance(nested.get(key), bool):
                clean[key] = nested[key]
        for key in ("operation_type", "type"):
            item = nested.get(key)
            if isinstance(item, str) and len(item) <= 32:
                clean[key] = item.casefold()
        if clean:
            result[nested_name] = clean
    return result


def normalize_verification_plan(plan: object) -> dict | None:
    """Validate a module-provided plan and keep it out of persisted finding data.

    The first implementation deliberately supports only GET/query SQL boolean
    retests. Extending coverage requires an explicit strategy implementation.
    """
    if not isinstance(plan, dict):
        return None
    strategy = str(plan.get("strategy") or "").strip().casefold()
    if strategy != "sql_boolean_pair":
        return None
    url = _safe_endpoint(plan.get("url"))
    method = str(plan.get("method") or "GET").strip().upper()
    location = str(plan.get("input_location") or "").strip().casefold()
    parameter = str(plan.get("parameter") or "").strip()
    baseline = plan.get("baseline_value")
    if (
        not url
        or method != "GET"
        or location != "query"
        or not _PARAMETER_NAME.fullmatch(parameter)
        or _SENSITIVE_PARAMETER.search(parameter)
        or not isinstance(baseline, (str, int, float))
        or isinstance(baseline, bool)
    ):
        return None
    baseline_value = str(baseline)
    if not baseline_value or len(baseline_value) > _MAX_PARAM_VALUE:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in baseline_value):
        return None

    query_params = {}
    raw_params = plan.get("query_params", {})
    if isinstance(raw_params, dict):
        for raw_name, raw_value in list(raw_params.items())[:_MAX_PARAMS]:
            name = str(raw_name or "").strip()
            if (
                not _PARAMETER_NAME.fullmatch(name)
                or _SENSITIVE_PARAMETER.search(name)
            ):
                continue
            values = raw_value if isinstance(raw_value, (list, tuple)) else [raw_value]
            safe_values = []
            for item in values[:5]:
                if not isinstance(item, (str, int, float)) or isinstance(item, bool):
                    continue
                text = str(item)
                if (
                    len(text) <= _MAX_PARAM_VALUE
                    and not any(ord(char) < 0x20 or ord(char) == 0x7F for char in text)
                ):
                    safe_values.append(text)
            if safe_values:
                query_params[name] = safe_values if isinstance(raw_value, (list, tuple)) else safe_values[0]
    query_params[parameter] = baseline_value

    return {
        "strategy": strategy,
        "url": url,
        "method": method,
        "input_location": location,
        "parameter": parameter,
        "baseline_value": baseline_value,
        "query_params": query_params,
        "read_only_metadata": _safe_read_only_metadata(plan.get("read_only_metadata")),
    }


class ActiveVerificationEngine:
    """Runs deterministic, low-impact retests using the scanner's scoped request path."""

    def __init__(self, context, plans: dict | None = None):
        self.context = context
        self.plans = plans if isinstance(plans, dict) else {}
        self.options = getattr(context, "options", {}) or {}
        self.requests_sent = 0
        self.requests_blocked = 0
        self.request_calls = 0
        self._seen = set()
        # Identical endpoint/parameter/strategy plans share one bounded retest.
        self._plan_results = {}

    def _preflight(self, plan: dict) -> str:
        if self.options.get("active_verification_enabled") is False:
            return "active_verification_disabled"
        url = plan["url"]
        if not is_critical_route_active_test_allowed(url, self.options):
            return "critical_route_requires_exact_path_approval"
        if is_stateful_request_target(url):
            return "stateful_route_not_eligible_for_read_only_verification"
        read_only = is_read_only_assessment_endpoint(
            url, plan.get("read_only_metadata", {})
        )
        if not read_only and not is_critical_route_test_authorized(url, self.options):
            return "read_only_endpoint_contract_not_established"
        scope_check = getattr(self.context, "is_in_scope", None)
        if callable(scope_check) and not scope_check(url):
            return "target_outside_approved_scope"
        try:
            remaining = float(getattr(self.context, "remaining_scan_seconds", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            remaining = 0
        if remaining <= 1:
            return "insufficient_scan_time"
        return ""

    def _request(self, finding: dict, plan: dict, probe_kind: str, value: str, params: dict):
        if self.request_calls >= _MAX_REQUESTS:
            return None, {
                "probe_kind": probe_kind,
                "request_status": "budget_exhausted",
                "recorded_at": _timestamp(),
            }
        try:
            remaining = float(getattr(self.context, "remaining_scan_seconds", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            remaining = 0
        if remaining <= 1:
            return None, {
                "probe_kind": probe_kind,
                "request_status": "time_budget_exhausted",
                "recorded_at": _timestamp(),
            }

        self.request_calls += 1
        scanner = getattr(self.context, "_scanner", None)
        stats = getattr(scanner, "results", {}).get("scan_stats", {}) if scanner else {}
        before_sent = int(stats.get("requests_made", 0) or 0) if isinstance(stats, dict) else 0
        before_blocked = int(stats.get("requests_blocked", 0) or 0) if isinstance(stats, dict) else 0
        request_reference = "VRQ-" + _digest({
            "finding_id": finding.get("finding_id"),
            "url": plan["url"],
            "parameter": plan["parameter"],
            "probe_kind": probe_kind,
            "value_sha256": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest(),
        })[:24]
        response = None
        error_type = None
        try:
            response = self.context.make_request(
                "GET",
                plan["url"],
                params=params,
                timeout=8,
                allow_redirects=False,
                observe_passive=False,
            )
        except Exception as exc:
            error_type = type(exc).__name__

        after_stats = getattr(scanner, "results", {}).get("scan_stats", {}) if scanner else {}
        sent_delta = 0
        blocked_delta = 0
        if isinstance(after_stats, dict) and scanner:
            after_sent = int(after_stats.get("requests_made", 0) or 0)
            after_blocked = int(after_stats.get("requests_blocked", 0) or 0)
            sent_delta = max(0, after_sent - before_sent)
            blocked_delta = max(0, after_blocked - before_blocked)
            self.requests_sent += sent_delta
            self.requests_blocked += blocked_delta
        elif response is not None:
            sent_delta = 1
            self.requests_sent += 1

        request_status = (
            "response_received" if response is not None
            else "sent_no_response" if sent_delta
            else "policy_blocked" if blocked_delta
            else "not_sent"
        )
        attempt = {
            "probe_kind": probe_kind,
            "request_reference": request_reference,
            "method": "GET",
            "endpoint_locator": plan["url"],
            "parameter": plan["parameter"],
            "input_location": "query",
            "value_sha256": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest(),
            "recorded_at": _timestamp(),
            "request_status": request_status,
        }
        if error_type:
            attempt["error_type"] = error_type

        if response is not None:
            profile = self._response_profile(response, (value, plan["baseline_value"]))
            response_reference = build_response_reference({
                "status_code": profile["status"],
                "content_type": profile["content_type"],
                "response_hash": profile["hash"],
            })
            attempt["response_status"] = profile["status"]
            attempt["response_hash"] = profile["hash"]
            attempt["response_reference"] = response_reference
            return profile, attempt
        return None, attempt

    @staticmethod
    def _response_profile(response, probe_values=()) -> dict:
        try:
            body = str(getattr(response, "text", "") or "")[:_MAX_BODY_PROFILE]
        except Exception:
            body = ""
        for value in probe_values:
            text = str(value or "")
            if not text:
                continue
            for variant in (text, quote(text, safe=""), html.escape(text)):
                body = body.replace(variant, "")
        body = _DYNAMIC_UUID.sub("<uuid>", body)
        body = re.sub(
            r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b",
            "<timestamp>",
            body,
        )
        headers = getattr(response, "headers", {}) or {}
        content_type = str(
            headers.get("Content-Type", headers.get("content-type", ""))
        ).split(";", 1)[0].strip().casefold()
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            status = 0
        return {
            "status": status,
            "content_type": content_type[:128],
            "body": body,
            "hash": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
        }

    @staticmethod
    def _similarity(left: dict, right: dict) -> float:
        if (
            not isinstance(left, dict)
            or not isinstance(right, dict)
            or left.get("status") != right.get("status")
            or left.get("content_type") != right.get("content_type")
        ):
            return 0.0
        return SequenceMatcher(
            None, left.get("body", ""), right.get("body", ""), autojunk=True
        ).ratio()

    @staticmethod
    def _boolean_pair(original: str) -> tuple[str, str, str] | None:
        value = str(original or "").strip()
        if not value or len(value) > _MAX_PARAM_VALUE:
            return None
        nonce = uuid.uuid4().hex[:8]
        if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
            operand = int(nonce, 16)
            return (
                f"{value} AND {operand}={operand}",
                f"{value} AND {operand}={operand + 1}",
                "numeric_boolean_pair",
            )
        return (
            value + f"' AND '{nonce}'='{nonce}",
            value + f"' AND '{nonce}'='{nonce}x",
            "string_boolean_pair",
        )

    def _verify_sql_boolean_pair(self, finding: dict, plan: dict) -> dict:
        pair = self._boolean_pair(plan["baseline_value"])
        if not pair:
            return {
                "verification_status": "inconclusive",
                "reason_code": "baseline_value_unusable",
                "reason": "A safe baseline value could not be synthesized for the query parameter.",
                "attempts": [],
            }
        true_value, false_value, pair_kind = pair
        base_params = dict(plan.get("query_params", {}))
        parameter = plan["parameter"]

        def params_with(value):
            params = dict(base_params)
            params[parameter] = value
            return params

        profiles = {}
        attempts = []
        sequence = (
            ("baseline", plan["baseline_value"]),
            ("true_branch", true_value),
            ("false_branch", false_value),
            ("repeat_true", true_value),
            ("repeat_false", false_value),
        )
        sent_before = self.requests_sent
        for probe_kind, value in sequence:
            profile, attempt = self._request(
                finding, plan, probe_kind, value, params_with(value)
            )
            attempts.append(attempt)
            if profile is None:
                was_sent = self.requests_sent > sent_before
                request_status = attempt.get("request_status")
                reason_code = (
                    "verification_request_budget_exhausted"
                    if request_status in {"budget_exhausted", "time_budget_exhausted"}
                    else "verification_request_policy_blocked"
                    if request_status == "policy_blocked"
                    else "verification_request_unavailable"
                )
                return {
                    "verification_status": "inconclusive" if was_sent else "not_tested",
                    "reason_code": reason_code,
                    "reason": (
                        "The request was blocked by the active verification policy."
                        if request_status == "policy_blocked"
                        else "The bounded verification request did not produce a usable response."
                    ),
                    "probe_kind": pair_kind,
                    "attempts": attempts,
                }
            if profile["status"] < 200 or profile["status"] >= 300:
                return {
                    "verification_status": "inconclusive",
                    "reason_code": "verification_baseline_or_probe_http_error",
                    "reason": "A baseline or differential probe did not return a successful 2xx response.",
                    "probe_kind": pair_kind,
                    "attempts": attempts,
                }
            profiles[probe_kind] = profile

        baseline = profiles["baseline"]
        true_profile = profiles["true_branch"]
        false_profile = profiles["false_branch"]
        repeat_true = profiles["repeat_true"]
        repeat_false = profiles["repeat_false"]
        true_similarity = self._similarity(baseline, true_profile)
        false_similarity = self._similarity(baseline, false_profile)
        branch_similarity = self._similarity(true_profile, false_profile)
        true_repeatability = self._similarity(true_profile, repeat_true)
        false_repeatability = self._similarity(false_profile, repeat_false)

        verified = (
            true_similarity >= 0.90
            and false_similarity <= 0.82
            and branch_similarity <= 0.82
            and true_repeatability >= 0.94
            and false_repeatability >= 0.94
        )
        rejected = (
            true_similarity >= 0.94
            and false_similarity >= 0.94
            and branch_similarity >= 0.94
            and true_repeatability >= 0.94
            and false_repeatability >= 0.94
        )
        status = "verified" if verified else "rejected" if rejected else "inconclusive"
        reason_code = {
            "verified": "repeatable_boolean_response_split",
            "rejected": "boolean_pair_did_not_change_response",
            "inconclusive": "boolean_pair_not_repeatable_or_ambiguous",
        }[status]
        reason = {
            "verified": "A fresh true/false SQL predicate pair reproduced a stable differential response.",
            "rejected": "The fresh true/false predicates produced the same stable response; the SQL injection hypothesis was not reproduced.",
            "inconclusive": "The fresh predicate pair did not produce a sufficiently stable or distinct response pattern.",
        }[status]
        return {
            "verification_status": status,
            "reason_code": reason_code,
            "reason": reason,
            "probe_kind": pair_kind,
            "comparison": {
                "baseline_to_true_similarity": round(true_similarity, 4),
                "baseline_to_false_similarity": round(false_similarity, 4),
                "true_to_false_similarity": round(branch_similarity, 4),
                "true_branch_repeatability": round(true_repeatability, 4),
                "false_branch_repeatability": round(false_repeatability, 4),
            },
            "response_fingerprints": {
                "baseline": baseline["hash"],
                "true": true_profile["hash"],
                "false": false_profile["hash"],
                "repeat_true": repeat_true["hash"],
                "repeat_false": repeat_false["hash"],
            },
            "attempts": attempts,
        }

    def run(self, findings: list) -> dict:
        summary = {
            "findings_considered": 0,
            "candidate": 0,
            "verified": 0,
            "rejected": 0,
            "inconclusive": 0,
            "not_tested": 0,
            "verification_reused_count": 0,
            "evidence_supported": 0,
            "manual_review_required": 0,
            "invalid_record": 0,
            "cross_engine_corroborated": 0,
            "requests_sent": 0,
            "requests_blocked": 0,
            "active_verification_performed": False,
            "verification_mode": "active_read_only_retest_with_evidence_integrity",
            "strategies_available": ["sql_boolean_pair"],
        }
        items = findings if isinstance(findings, list) else []
        unique_findings = []
        for finding in items:
            if not isinstance(finding, dict):
                continue
            key = str(finding.get("identity_key") or finding.get("finding_id") or "")
            if key and key in self._seen:
                continue
            if key:
                self._seen.add(key)
            unique_findings.append(finding)
        deferred_findings = unique_findings[_MAX_FINDINGS:]
        if deferred_findings:
            summary["findings_deferred_by_limit"] = len(deferred_findings)
            unique_findings = unique_findings[:_MAX_FINDINGS]

        for finding in unique_findings:
            summary["findings_considered"] += 1
            integrity = verify_finding_evidence(finding)
            integrity_status = integrity.get("verification_status", "invalid_record")
            summary[integrity_status] = summary.get(integrity_status, 0) + 1
            if integrity.get("cross_engine_corroborated") is True:
                summary["cross_engine_corroborated"] += 1

            identity_key = str(finding.get("identity_key") or "")
            raw_plans = self.plans.get(identity_key, []) if identity_key else []
            if isinstance(raw_plans, dict):
                raw_plans = [raw_plans]
            plans = [
                normalized for item in (raw_plans or [])
                if (normalized := normalize_verification_plan(item)) is not None
            ]
            plan = next((item for item in plans if item["strategy"] == "sql_boolean_pair"), None)

            active_result = None
            verification_reused = False
            reused_from_finding_id = None
            if plan is None:
                status = "candidate"
                reason_code = "no_registered_safe_verification_plan"
                reason = "The finding has no registered safe retest plan; it remains a candidate."
                mode = "candidate_requires_strategy"
            else:
                plan_key = _digest({
                    "strategy": plan.get("strategy"),
                    "url": plan.get("url"),
                    "method": plan.get("method"),
                    "input_location": plan.get("input_location"),
                    "parameter": plan.get("parameter"),
                    "baseline_value": plan.get("baseline_value"),
                    "query_params": plan.get("query_params"),
                    "read_only_metadata": plan.get("read_only_metadata"),
                })
                cached = self._plan_results.get(plan_key)
                if cached is not None:
                    active_result = copy.deepcopy(cached["result"])
                    status = active_result.get("verification_status", "inconclusive")
                    reason_code = active_result.get("reason_code", "verification_result_reused")
                    reason = active_result.get("reason", "A previous identical verification plan was reused.")
                    mode = "active_read_only_retest_reused"
                    verification_reused = True
                    reused_from_finding_id = cached.get("finding_id")
                else:
                    reason_code = self._preflight(plan)
                    if reason_code:
                        status = "not_tested"
                        reason = {
                            "active_verification_disabled": "Active verification is disabled for this scan.",
                            "critical_route_requires_exact_path_approval": "The route requires explicit exact-path approval.",
                            "stateful_route_not_eligible_for_read_only_verification": "State-changing routes are not eligible for this read-only verifier.",
                            "read_only_endpoint_contract_not_established": "The endpoint could not be established as read-only.",
                            "target_outside_approved_scope": "The endpoint is outside the approved scan scope.",
                            "insufficient_scan_time": "The scan time budget is insufficient for a bounded retest.",
                        }.get(reason_code, "The verification policy did not permit this test.")
                        mode = "policy_preflight"
                    elif self.request_calls + 5 > _MAX_REQUESTS:
                        status = "not_tested"
                        reason_code = "verification_request_budget_exhausted"
                        reason = "The scan-wide active verification request budget has been reached."
                        mode = "policy_preflight"
                    else:
                        try:
                            active_result = self._verify_sql_boolean_pair(finding, plan)
                        except Exception as exc:
                            active_result = {
                                "verification_status": "inconclusive",
                                "reason_code": "verification_strategy_exception",
                                "reason": "The verification strategy failed safely; no further probes were scheduled.",
                                "error_type": type(exc).__name__,
                                "attempts": [],
                            }
                        status = active_result.get("verification_status", "inconclusive")
                        reason_code = active_result.get("reason_code", "verification_inconclusive")
                        reason = active_result.get("reason", "The active verification did not reach a conclusive result.")
                        mode = "active_read_only_retest"
                        self._plan_results[plan_key] = {
                            "finding_id": finding.get("finding_id"),
                            "result": copy.deepcopy(active_result),
                        }

            verification = {
                **integrity,
                "evidence_integrity_status": integrity_status,
                "evidence_integrity": integrity,
                "verification_status": status,
                "verification_mode": mode,
                "active_verification_performed": bool(
                    active_result and any(
                        item.get("request_status") in {"response_received", "sent_no_response"}
                        for item in active_result.get("attempts", [])
                        if isinstance(item, dict)
                    )
                ),
                "original_request_reference": finding.get("request_reference"),
                "original_request_locator": finding.get("request_locator") or "",
                "verification_reused": verification_reused,
                "reused_from_finding_id": reused_from_finding_id,
                "reason_code": reason_code,
                "reason": reason,
                "verification_completed_at": _timestamp() if active_result else None,
                "verified_at": _timestamp() if status == "verified" else None,
            }
            if active_result:
                verification.update({
                    key: value for key, value in active_result.items()
                    if key not in {"verification_status", "reason_code", "reason"}
                })
            finding["verification"] = verification
            if verification_reused:
                summary["verification_reused_count"] += 1
            finding["verification_status"] = status
            finding["finding_state"] = status
            summary[status] = summary.get(status, 0) + 1

        # Findings beyond the bounded active-verification window still receive
        # an explicit terminal assessment state instead of silently remaining
        # without a verification result in the report.
        for finding in deferred_findings:
            summary["findings_considered"] += 1
            integrity = verify_finding_evidence(finding)
            integrity_status = integrity.get("verification_status", "invalid_record")
            summary[integrity_status] = summary.get(integrity_status, 0) + 1
            if integrity.get("cross_engine_corroborated") is True:
                summary["cross_engine_corroborated"] += 1
            verification = {
                **integrity,
                "evidence_integrity_status": integrity_status,
                "evidence_integrity": integrity,
                "verification_status": "not_tested",
                "verification_mode": "policy_preflight",
                "active_verification_performed": False,
                "original_request_reference": finding.get("request_reference"),
                "original_request_locator": finding.get("request_locator") or "",
                "verification_reused": False,
                "reason_code": "verification_finding_limit_reached",
                "reason": "The bounded finding-verification limit was reached; no active retest was scheduled for this finding.",
            }
            finding["verification"] = verification
            finding["verification_status"] = "not_tested"
            finding["finding_state"] = "not_tested"
            summary["not_tested"] += 1

        summary["requests_sent"] = self.requests_sent
        summary["requests_blocked"] = self.requests_blocked
        summary["active_verification_performed"] = self.requests_sent > 0
        if not summary["active_verification_performed"]:
            summary["verification_mode"] = "candidate_and_policy_assessment_with_evidence_integrity"
        return summary
