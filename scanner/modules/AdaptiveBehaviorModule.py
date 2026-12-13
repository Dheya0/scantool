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
import unicodedata
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlparse, parse_qs

from ..base_module import ScannerModule
from ..safe_assessment import is_critical_route_active_test_allowed


class AdaptiveBehaviorModule(ScannerModule):
    PHASE = 4

    MAX_POINTS = 20
    MAX_REQUESTS = 120
    MAX_PROBES_PER_POINT = 3
    MAX_BODY_CHARS = 24000
    MIN_ANOMALY_SCORE = 0.34
    MAX_BASELINE_NOISE = 0.30

    _SAFE_METHODS = {"get", "head", "options", "post"}
    _STATEFUL_ROUTE_PARTS = {
        "logout", "signout", "delete", "remove", "destroy", "reset",
        "transfer", "checkout", "purchase", "unsubscribe",
        "revoke", "confirm", "submit", "create", "update", "upload",
    }
    _SENSITIVE_PARTS = (
        "password", "passwd", "secret", "token", "csrf", "session",
        "authorization", "credential", "apikey", "privatekey", "signature",
        "command", "cmd", "shell", "exec", "process", "script",
        "webhook", "callback", "redirect", "payment", "transfer",
    )

    def run(self):
        options = getattr(self.context, "options", {})
        if options.get("adaptive_discovery", True) is False:
            self.logger.info("Adaptive behavior discovery disabled by scan options.")
            return

        summary = {
            "engine": "adaptive_hypothesis_and_differential_reasoning",
            "signature_independent": True,
            "payload_catalog_required": False,
            "input_points_found": 0,
            "input_points_tested": 0,
            "probes_sent": 0,
            "candidate_count": 0,
            "confirmed_anomalies": 0,
            "independently_corroborated_candidates": 0,
            "rejected_unstable_anomalies": 0,
            "skipped_sensitive": 0,
            "skipped_stateful": 0,
            "skipped_high_risk_route": 0,
            "skipped_out_of_scope": 0,
            "unstable_baselines": 0,
            "request_budget": self.MAX_REQUESTS,
            "browser_network_observations": len(
                self.context.get_shared_data("browser_network_observations", []) or []
            ),
            "browser_dom_transitions": len(
                self.context.get_shared_data("browser_dom_transitions", []) or []
            ),
        }

        points = self._collect_injection_points()
        summary["input_points_found"] = len(points)
        plan = self.context.get_shared_data("adaptive_test_plan", {}) or {}
        points, plan_metrics = self._prioritize_points_with_plan(points, plan, options)
        summary.update(plan_metrics)
        selected_points = [
            point for point in points
            if not point.get("_adaptive_test_deferred")
        ][: self.MAX_POINTS]
        task_ledger = self._build_task_execution_ledger(plan, points, selected_points)
        summary["adaptive_tasks_supported"] = len(task_ledger)
        summary["adaptive_tasks_matched"] = sum(1 for item in task_ledger.values() if item["matched_points"] > 0)
        summary["adaptive_tasks_queued"] = sum(1 for item in task_ledger.values() if item["selected_points"] > 0)
        summary["adaptive_tasks_deferred"] = int(
            plan_metrics.get("adaptive_plan_deferred_tasks", 0) or 0
        )
        summary["deferred_points_skipped"] = int(plan_metrics.get("deferred_points_skipped", 0))
        request_count = 0
        reasoning_traces = []

        # Safe mode is invariant: configuration cannot silently enable POST/PUT/PATCH/DELETE.
        for point in selected_points:
            point_requests_before = request_count
            point_tested = False
            point_plan = point.get("_adaptive_test_plan", {})
            point_task_ids = point_plan.get("task_ids", []) if isinstance(point_plan, dict) else []
            point_fingerprint = self._adaptive_point_fingerprint(point)

            def finish_point(state):
                self._record_task_execution(
                    task_ledger, point_task_ids, state,
                    requests_sent=request_count - point_requests_before,
                    tested=point_tested,
                    point_fingerprint=point_fingerprint,
                )

            if request_count >= self.MAX_REQUESTS or self.context.remaining_scan_seconds <= 0:
                finish_point("budget_exhausted")
                continue

            method = str(point.get("method", "get")).lower()
            if method not in self._SAFE_METHODS:
                summary["skipped_stateful"] += 1
                finish_point("blocked_policy")
                continue
            if method == "post" and not self._is_read_only_post(point):
                summary["skipped_stateful"] += 1
                finish_point("blocked_policy")
                continue
            if method == "post":
                point.setdefault("context", {})["assessment_read_only"] = True

            parameter = str(point.get("param", ""))
            location = str(point.get("input_location", "query")).lower()
            if self._is_sensitive_input(parameter, location):
                summary["skipped_sensitive"] += 1
                finish_point("blocked_policy")
                continue

            url = str(point.get("url", ""))
            if not url or not self.context.is_in_scope(url):
                summary["skipped_out_of_scope"] += 1
                finish_point("blocked_policy")
                continue
            if not is_critical_route_active_test_allowed(url, options):
                summary["skipped_high_risk_route"] += 1
                finish_point("blocked_policy")
                continue
            if self._is_high_risk_route(url, parameter):
                summary["skipped_high_risk_route"] += 1
                finish_point("blocked_policy")
                continue

            baseline_value = self._raw_baseline_value(point)
            probes = self._generate_probes(baseline_value, point)[: self.MAX_PROBES_PER_POINT]
            if not probes:
                finish_point("no_probe_available")
                continue

            if request_count + 2 > self.MAX_REQUESTS:
                finish_point("budget_exhausted")
                continue
            baseline_response, _ = self._send_payload(point, baseline_value)
            request_count += 1
            control_response, _ = self._send_payload(point, baseline_value)
            request_count += 1
            summary["probes_sent"] += 2
            if baseline_response is None or control_response is None:
                finish_point("baseline_failed")
                continue

            baseline = self._profile(baseline_response)
            control = self._profile(control_response)
            baseline_noise, baseline_signals = self._distance(baseline, control)
            if baseline_noise >= self.MAX_BASELINE_NOISE:
                summary["unstable_baselines"] += 1
                finish_point("baseline_unstable")
                continue

            summary["input_points_tested"] += 1
            threshold = max(self.MIN_ANOMALY_SCORE, baseline_noise + 0.15)
            evaluated = []
            successful_probe_count = 0
            probe_budget_exhausted = False

            # Active learning: evaluate cheap type/shape probes first. A later probe
            # is considered only if the earlier one was inconclusive or exposed a new
            # response contract; no exploit-string dictionary is consulted.
            pending_probes = list(self._prioritize_probes(probes, point, baseline))
            first_anomaly = None
            probes_attempted = 0
            while pending_probes and probes_attempted < self.MAX_PROBES_PER_POINT:
                if request_count >= self.MAX_REQUESTS or self.context.remaining_scan_seconds <= 0:
                    probe_budget_exhausted = True
                    break

                if first_anomaly is not None:
                    # The first observation changes the next experiment. Prefer a
                    # different transformation that challenges the same inferred branch.
                    pending_probes = self._prioritize_followup_probes(
                        pending_probes, first_anomaly.get("signals", []), point, baseline
                    )

                probe_kind, probe_value = pending_probes.pop(0)
                response, _ = self._send_payload(point, probe_value)
                request_count += 1
                probes_attempted += 1
                summary["probes_sent"] += 1
                if response is None:
                    continue

                successful_probe_count += 1
                if not point_tested:
                    point_tested = True
                    if point.get("_adaptive_test_plan"):
                        summary["planned_points_tested"] += 1
                observed = self._profile(response)
                score, signals = self._distance(baseline, observed)
                item = {
                    "probe_kind": probe_kind,
                    "probe_value": self._safe_probe_label(probe_value),
                    "score": score,
                    "signals": signals,
                    "profile": observed,
                    "probe_status": observed["status"],
                    "probe_length": observed["length"],
                    "probe_hash": observed["body_hash"],
                    "raw_value": probe_value,
                    "independent_corroboration": False,
                }
                evaluated.append(item)

                if score >= threshold:
                    if first_anomaly is None:
                        first_anomaly = item
                    elif item.get("raw_value") != first_anomaly.get("raw_value"):
                        item["independent_corroboration"] = True
                        first_anomaly["independent_corroboration"] = True
                        summary["independently_corroborated_candidates"] += 1
                        # Two distinct transformations reached the same anomalous
                        # branch; the remaining budget is better spent on restore.
                        break

            anomalies = [item for item in evaluated if item["score"] >= threshold]
            if not anomalies:
                if probe_budget_exhausted:
                    finish_point("budget_exhausted")
                elif successful_probe_count and successful_probe_count == probes_attempted:
                    finish_point("assessed_no_anomaly")
                else:
                    finish_point("probe_requests_failed")
                continue

            best = max(anomalies, key=lambda item: item["score"])
            if request_count + 2 > self.MAX_REQUESTS or self.context.remaining_scan_seconds <= 0:
                summary["candidate_count"] += 1
                summary["rejected_unstable_anomalies"] += 1
                reasoning_traces.append(self._reasoning_trace(point, baseline, best, False, "verification_budget_exhausted"))
                finish_point("budget_exhausted")
                continue

            confirm_response, _ = self._send_payload(point, best["raw_value"])
            request_count += 1
            summary["probes_sent"] += 1
            restore_response, _ = self._send_payload(point, baseline_value)
            request_count += 1
            summary["probes_sent"] += 1

            if confirm_response is None or restore_response is None:
                summary["candidate_count"] += 1
                summary["rejected_unstable_anomalies"] += 1
                reasoning_traces.append(self._reasoning_trace(point, baseline, best, False, "confirmation_request_failed"))
                finish_point("confirmation_failed")
                continue

            confirmation_profile = self._profile(confirm_response)
            restore_profile = self._profile(restore_response)
            repeat_distance, repeat_signals = self._distance(best["profile"], confirmation_profile)
            restore_distance, restore_signals = self._distance(baseline, restore_profile)

            repeat_threshold = max(0.20, baseline_noise + 0.10)
            confirmed = repeat_distance <= repeat_threshold and restore_distance < threshold
            summary["candidate_count"] += 1
            if confirmed:
                summary["confirmed_anomalies"] += 1
            else:
                summary["rejected_unstable_anomalies"] += 1

            verification = {
                "repeat_distance": repeat_distance,
                "repeat_threshold": round(repeat_threshold, 3),
                "repeat_signals": repeat_signals,
                "restore_distance": restore_distance,
                "restore_threshold": round(threshold, 3),
                "restore_signals": restore_signals,
                "repeatable": repeat_distance <= repeat_threshold,
                "baseline_restored": restore_distance < threshold,
                "confirmed_behavioral_anomaly": confirmed,
            }
            reasoning_traces.append(
                self._reasoning_trace(point, baseline, best, confirmed, "verified" if confirmed else "not_reproducible", verification)
            )

            if confirmed:
                best["confirmation"] = verification
                self._report_candidate(
                    point=point,
                    baseline=baseline,
                    baseline_noise=baseline_noise,
                    threshold=threshold,
                    anomaly=best,
                    anomaly_count=len(anomalies),
                )
                finish_point("behavioral_anomaly")
            else:
                finish_point("anomaly_not_reproducible")

        finalized_ledger = self._finalize_task_execution_ledger(task_ledger)
        summary["adaptive_tasks_assessed"] = sum(1 for item in finalized_ledger if item["tested_points"] > 0)
        summary["adaptive_tasks_clean"] = sum(1 for item in finalized_ledger if item["result_state"] == "assessed_no_anomaly")
        summary["adaptive_tasks_anomalous"] = sum(1 for item in finalized_ledger if item["result_state"] == "behavioral_anomaly")
        summary["adaptive_tasks_inconclusive"] = sum(1 for item in finalized_ledger if item["result_state"] in {"inconclusive", "partially_assessed"})
        summary["requests_sent"] = request_count
        executable_points = sum(1 for point in points if not point.get("_adaptive_test_deferred"))
        summary["input_points_truncated"] = max(0, executable_points - self.MAX_POINTS)
        self.context.set_shared_data("adaptive_behavior_summary", summary)
        self.context.set_shared_data("adaptive_reasoning_traces", reasoning_traces[:100])
        self.context.set_shared_data("adaptive_task_execution_ledger", finalized_ledger)
        self.logger.info("Adaptive reasoning summary: %s", summary)

    @classmethod
    def _is_read_only_post(cls, point):
        """Allow POST probes only with explicit read-only metadata, never from route names."""
        context = point.get("context", {}) or {}
        if not isinstance(context, dict):
            context = {}
        url = str(point.get("url", ""))
        parameter = str(point.get("param", ""))
        if cls._is_high_risk_route(url, parameter):
            return False

        operation_type = str(
            context.get("operation_type") or context.get("graphql_operation") or ""
        ).strip().casefold()
        operation_kind = operation_type.split(None, 1)[0].rstrip(":") if operation_type else ""
        if operation_kind in {"mutation", "subscription", "write", "stateful", "action"}:
            return False

        headers = context.get("headers", {})
        if not isinstance(headers, dict):
            headers = {}
        read_only_header = any(
            str(value).strip().casefold() == "true"
            for key, value in headers.items()
            if str(key).strip().casefold() == "x-read-only"
        )
        explicitly_read_only = (
            context.get("read_only") is True
            or context.get("x-read-only") is True
            or read_only_header
            or operation_kind in {"query", "read", "read_only", "readonly"}
        )
        return bool(explicitly_read_only)

    @classmethod
    def _is_high_risk_route(cls, url, parameter):
        parsed = urlparse(str(url or ""))
        path_parts = {
            part.casefold()
            for part in re.split(r"[/_.\-]+", parsed.path or "")
            if part
        }
        if path_parts.intersection(cls._STATEFUL_ROUTE_PARTS):
            return True
        parameter_tokens = {
            token.casefold()
            for token in re.split(r"[/_.\\-]+", str(parameter or ""))
            if token
        }
        return bool(parameter_tokens.intersection(cls._STATEFUL_ROUTE_PARTS)) or bool(
            parameter_tokens.intersection({
                "action", "operation", "submit", "confirm", "delete", "remove",
                "transfer", "payment", "checkout", "purchase", "logout", "reset",
            })
        )

    @staticmethod
    def _normalized_route_identity(value):
        """Create a strict origin/path identity; query values never affect route matching."""
        try:
            parsed = urlparse(str(value or ""))
            host = (parsed.hostname or "").casefold().rstrip(".")
            scheme = (parsed.scheme or "").casefold()
            if not host or scheme not in {"http", "https"}:
                return None
            port = parsed.port
        except (TypeError, ValueError):
            return None
        if port == (443 if scheme == "https" else 80):
            port = None
        path = re.sub(r"/{2,}", "/", parsed.path or "/")
        path = path.rstrip("/") or "/"
        return scheme, host, port, path

    @classmethod
    def _planned_route_matches(cls, point_url, target_locator):
        point_identity = cls._normalized_route_identity(point_url)
        target_identity = cls._normalized_route_identity(target_locator)
        if not point_identity or not target_identity:
            return False
        if point_identity[:3] != target_identity[:3]:
            return False
        point_path, target_path = point_identity[3], target_identity[3]
        if point_path == target_path:
            return True
        # Graph routes may contain stable path templates such as /records/{id}.
        segments = target_path.strip("/").split("/") if target_path != "/" else []
        if not segments:
            return False
        pattern = "/".join(
            r"[^/]+" if part.startswith("{") and part.endswith("}") else re.escape(part)
            for part in segments
        )
        if target_path.startswith("/"):
            pattern = "/" + pattern
        return bool(re.fullmatch(pattern, point_path))

    @classmethod
    def _prioritize_points_with_plan(cls, points, plan, options=None):
        """Route fresh input points and skip only inputs with a matching clean history.

        A task's stored fingerprint covers the whole current input set. Changes in
        route, method, parameter, location, body shape, or JSON path invalidate the
        previous clean decision. Partially assessed tasks carry forward only hashes
        of points proven clean; those points are not sent again.
        """
        plan = plan if isinstance(plan, dict) else {}
        tasks = plan.get("tasks", [])
        if not isinstance(tasks, list) or plan.get("status") != "ready":
            tasks = []

        def task_is_routable(task, decision):
            return (
                isinstance(task, dict)
                and task.get("decision") == decision
                and task.get("execution_performed") is False
                and "AdaptiveBehaviorModule" in (task.get("candidate_modules") or [])
                and str(task.get("method") or "").lower() in cls._SAFE_METHODS
            )

        def matching_tasks(point, candidates):
            point_method = str(point.get("method") or "GET").upper()
            url = str(point.get("url") or "")
            parameter = str(point.get("param") or "")
            location = str(point.get("input_location") or "query").lower()
            if (
                point_method.lower() not in cls._SAFE_METHODS
                or cls._is_sensitive_input(parameter, location)
                or cls._is_high_risk_route(url, parameter)
                or not is_critical_route_active_test_allowed(url, options or {})
                or (point_method == "POST" and not cls._is_read_only_post(point))
            ):
                return []
            matches = [
                task for task in candidates
                if str(task.get("method") or "").upper() == point_method
                and cls._planned_route_matches(url, task.get("target_locator"))
            ]
            return sorted(
                matches,
                key=lambda task: (
                    -int(task.get("priority_score", 0) or 0),
                    str(task.get("id") or ""),
                ),
            )

        eligible = [task for task in tasks if task_is_routable(task, "read_only_candidate")]
        deferred = [task for task in tasks if task_is_routable(task, "deferred_known_clean")]

        # Verify the exact input-point set before trusting a previously clean task.
        # Missing legacy fingerprints deliberately fail open to re-assessment.
        revalidated_deferred = []
        still_deferred = []
        for task in deferred:
            current_fingerprints = set()
            for point in points or []:
                if isinstance(point, dict) and matching_tasks(point, [task]):
                    current_fingerprints.add(cls._adaptive_point_fingerprint(point))
            current_input_fingerprint = hashlib.sha256(
                "|".join(sorted(current_fingerprints)).encode("utf-8", "replace")
            ).hexdigest()
            memory = task.get("memory", {})
            memory = memory if isinstance(memory, dict) else {}
            previous_input_fingerprint = str(memory.get("input_fingerprint") or "")
            if (
                not previous_input_fingerprint
                or previous_input_fingerprint != current_input_fingerprint
                or not current_fingerprints
            ):
                resumed = dict(task)
                resumed["decision"] = "read_only_candidate"
                resumed["revalidation_reason"] = "input_shape_changed_or_unverifiable"
                resumed_memory = dict(memory)
                # Structural identity is still valid; retain only prior clean
                # point hashes so unchanged inputs are not needlessly replayed.
                resumed_memory["input_fingerprint"] = current_input_fingerprint
                resumed["memory"] = resumed_memory
                revalidated_deferred.append(resumed)
            else:
                still_deferred.append(task)
        eligible.extend(revalidated_deferred)
        deferred = still_deferred

        # The runtime scheduler and its execution ledger must consume the same
        # revalidated decisions. Otherwise an item can be selected for execution
        # while the ledger still sees its stale deferred state and drops memory.
        if revalidated_deferred and isinstance(plan, dict):
            reopened_by_id = {
                str(task.get("id") or ""): task
                for task in revalidated_deferred
                if isinstance(task, dict) and task.get("id")
            }
            plan["tasks"] = [
                reopened_by_id.get(str(task.get("id") or ""), task)
                if isinstance(task, dict) else task
                for task in tasks
            ]
            plan_summary = plan.get("summary", {})
            plan_summary = dict(plan_summary) if isinstance(plan_summary, dict) else {}
            plan_summary["deferred_known_clean"] = len(deferred)
            plan_summary["read_only_candidates"] = len(eligible)
            plan["summary"] = plan_summary

        decorated = []
        matched_count = 0
        deferred_points = 0
        previously_tested_points = 0
        for raw_point in points or []:
            if not isinstance(raw_point, dict):
                continue
            point = dict(raw_point)
            fingerprint = cls._adaptive_point_fingerprint(point)
            matches = matching_tasks(point, eligible)
            if matches:
                fresh_matches = []
                for task in matches:
                    memory = task.get("memory", {})
                    memory = memory if isinstance(memory, dict) else {}
                    tested_before = memory.get("tested_point_fingerprints", [])
                    reusable_history = (
                        memory.get("same_target_fingerprint") is True
                        and memory.get("same_evidence_fingerprint") is True
                        and not (
                            memory.get("previous_state") == "assessed_no_anomaly"
                            and memory.get("due", True) is True
                        )
                    )
                    tested_before = set(
                        str(value) for value in tested_before
                        if isinstance(value, str) and len(value) == 64
                    ) if isinstance(tested_before, list) and reusable_history else set()
                    if fingerprint not in tested_before:
                        fresh_matches.append(task)

                all_task_ids = [str(item.get("id") or "")[:32] for item in matches[:10]]
                fresh_task_ids = [str(item.get("id") or "")[:32] for item in fresh_matches[:10]]
                point["_adaptive_test_plan"] = {
                    "task_ids": fresh_task_ids,
                    "observed_task_ids": all_task_ids,
                    "families": list(dict.fromkeys(
                        str(item.get("family") or "")[:64] for item in matches[:10]
                    )),
                    "priority_score": max(
                        0, min(100, int(matches[0].get("priority_score", 0) or 0))
                    ),
                }
                matched_count += 1
                if not fresh_matches:
                    point["_adaptive_test_deferred"] = {
                        "task_ids": all_task_ids,
                        "reason": "input_point_previously_assessed_clean",
                    }
                    previously_tested_points += 1
            else:
                deferred_matches = matching_tasks(point, deferred)
                if deferred_matches:
                    point["_adaptive_test_deferred"] = {
                        "task_ids": [str(item.get("id") or "")[:32] for item in deferred_matches[:10]],
                        "priority_score": max(
                            0, min(100, int(deferred_matches[0].get("priority_score", 0) or 0))
                        ),
                        "reason": "same_input_fingerprint_recently_assessed_clean",
                    }
                    deferred_points += 1
            decorated.append(point)

        decorated.sort(
            key=lambda point: (
                0 if (
                    point.get("_adaptive_test_plan")
                    and not point.get("_adaptive_test_deferred")
                ) else 2 if point.get("_adaptive_test_deferred") else 1,
                -int(
                    point.get("_adaptive_test_plan", {}).get(
                        "priority_score",
                        point.get("_adaptive_test_deferred", {}).get("priority_score", 0),
                    ) or 0
                ),
                str(point.get("url", "")),
                str(point.get("method", "")).lower(),
                str(point.get("param", "")),
                str(point.get("input_location", "")),
            )
        )
        executable_points = [
            point for point in decorated if not point.get("_adaptive_test_deferred")
        ]
        selected = executable_points[:cls.MAX_POINTS]
        return decorated, {
            "adaptive_plan_status": str(plan.get("status") or "unavailable")[:32],
            "adaptive_plan_read_only_tasks": len(eligible),
            "adaptive_plan_deferred_tasks": len(deferred),
            "adaptive_plan_revalidated_tasks": len(revalidated_deferred),
            "planned_points_matched": matched_count,
            "planned_points_selected": sum(
                1 for point in selected if point.get("_adaptive_test_plan")
            ),
            "planned_points_tested": 0,
            "deferred_points_skipped": deferred_points,
            "previously_tested_points_skipped": previously_tested_points,
            "plan_driven_point_ordering": bool(matched_count),
        }

    @classmethod
    def _adaptive_point_fingerprint(cls, point):
        """Hash an input-point identity; never retain its raw parameter name or value."""
        point = point if isinstance(point, dict) else {}
        context = point.get("context", {})
        context = context if isinstance(context, dict) else {}
        route = cls._normalized_route_identity(point.get("url"))
        identity = {
            "route": list(route) if route else [],
            "method": str(point.get("method") or "GET").upper(),
            "location": str(point.get("input_location") or "query").lower(),
            "parameter_hash": hashlib.sha256(
                str(point.get("param") or "").casefold().encode("utf-8", "replace")
            ).hexdigest(),
            "body_kind": str(point.get("body_kind") or "none").lower(),
            "json_path_hash": hashlib.sha256(
                json.dumps(context.get("json_path", []), ensure_ascii=False, sort_keys=True, default=str)
                .encode("utf-8", "replace")
            ).hexdigest(),
        }
        return hashlib.sha256(
            json.dumps(identity, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()

    @classmethod
    def _build_task_execution_ledger(cls, plan, ordered_points, selected_points):
        """Track full task coverage while retaining only bounded, irreversible hashes."""
        plan = plan if isinstance(plan, dict) else {}
        tasks = plan.get("tasks", [])
        if not isinstance(tasks, list):
            tasks = []
        eligible = [
            task for task in tasks
            if isinstance(task, dict)
            and task.get("decision") == "read_only_candidate"
            and task.get("execution_performed") is False
            and "AdaptiveBehaviorModule" in (task.get("candidate_modules") or [])
        ]
        ledger = {}
        max_tracked_points = 500
        for task in eligible[:300]:
            task_id = str(task.get("id") or "")[:32]
            if not task_id:
                continue

            matching = [
                point for point in (ordered_points or [])
                if isinstance(point, dict)
                and task_id in (
                    (
                        (point.get("_adaptive_test_plan") or {}).get("observed_task_ids", [])
                        + (point.get("_adaptive_test_plan") or {}).get("task_ids", [])
                    )
                    if isinstance(point.get("_adaptive_test_plan"), dict) else []
                )
            ]
            all_fingerprints = sorted(set(
                cls._adaptive_point_fingerprint(point) for point in matching
            ))
            retained_fingerprints = all_fingerprints[:max_tracked_points]

            selected_fingerprints = sorted(set(
                cls._adaptive_point_fingerprint(point)
                for point in (selected_points or [])
                if isinstance(point, dict)
                and isinstance(point.get("_adaptive_test_plan"), dict)
                and task_id in point["_adaptive_test_plan"].get("task_ids", [])
            ))
            memory = task.get("memory", {})
            memory = memory if isinstance(memory, dict) else {}
            reuse_prior_history = (
                memory.get("same_target_fingerprint") is True
                and memory.get("same_evidence_fingerprint") is True
                and not (
                    memory.get("previous_state") == "assessed_no_anomaly"
                    and memory.get("due", True) is True
                )
            )
            previous_tested = memory.get("tested_point_fingerprints", [])
            previous_tested = sorted(set(
                str(value)[:64]
                for value in previous_tested
                if isinstance(value, str) and len(value) == 64
            ))[:max_tracked_points] if isinstance(previous_tested, list) and reuse_prior_history else []
            initial_state = (
                "queued" if selected_fingerprints
                else "matched_not_selected" if matching
                else "no_matching_input"
            )
            input_fingerprint = hashlib.sha256(
                "|".join(all_fingerprints).encode("utf-8", "replace")
            ).hexdigest()
            ledger[task_id] = {
                "task_id": task_id,
                "family": str(task.get("family") or "")[:64],
                "target_asset_key": str(task.get("target_asset_key") or "")[:64],
                "target_locator": str(task.get("target_locator") or "")[:2048],
                "target_fingerprint": str(task.get("target_fingerprint") or "")[:64],
                "evidence_fingerprint": str(task.get("evidence_fingerprint") or "")[:64],
                "behavior_fingerprint": str(task.get("behavior_fingerprint") or "")[:64],
                "input_fingerprint": input_fingerprint,
                "priority_score": max(0, min(100, int(task.get("priority_score", 0) or 0))),
                "matched_points": len(all_fingerprints),
                "selected_points": len(selected_fingerprints),
                "tested_points": 0,
                "requests_sent": 0,
                "point_fingerprints": retained_fingerprints,
                "prior_tested_point_fingerprints": previous_tested,
                "tested_point_fingerprints": [],
                "tracking_truncated": len(all_fingerprints) > max_tracked_points,
                "outcomes": [],
                "initial_state": initial_state,
                "result_state": initial_state,
            }
        return ledger

    @staticmethod
    def _record_task_execution(ledger, task_ids, outcome, *, requests_sent=0, tested=False, point_fingerprint=""):
        if not isinstance(ledger, dict):
            return
        for task_id in task_ids or []:
            entry = ledger.get(str(task_id))
            if not isinstance(entry, dict):
                continue
            try:
                entry["requests_sent"] = min(
                    10000, int(entry.get("requests_sent", 0)) + max(0, int(requests_sent or 0))
                )
            except (TypeError, ValueError):
                entry["requests_sent"] = 0
            if tested:
                entry["tested_points"] = min(
                    1000, int(entry.get("tested_points", 0)) + 1
                )
                # Only a clean, completed point is reusable on the next scan.
                if outcome == "assessed_no_anomaly" and point_fingerprint:
                    seen = entry.setdefault("tested_point_fingerprints", [])
                    if point_fingerprint not in seen:
                        seen.append(point_fingerprint)
            outcomes = entry.setdefault("outcomes", [])
            if outcome and outcome not in outcomes and len(outcomes) < 12:
                outcomes.append(str(outcome)[:32])

    @classmethod
    def _finalize_task_execution_ledger(cls, ledger):
        """Mark a task clean only after every currently matched input was assessed."""
        output = []
        inconclusive_states = {
            "baseline_unstable", "baseline_failed", "confirmation_failed",
            "budget_exhausted", "probe_requests_failed", "anomaly_not_reproducible",
            "blocked_policy", "no_probe_available",
        }
        for task_id, source in (ledger or {}).items():
            if not isinstance(source, dict):
                continue
            entry = dict(source)
            outcomes = set(entry.get("outcomes", []))
            matched = max(0, int(entry.get("matched_points", 0) or 0))
            selected = max(0, int(entry.get("selected_points", 0) or 0))
            tested = max(0, int(entry.get("tested_points", 0) or 0))
            point_fingerprints = list(dict.fromkeys(
                str(value)[:64] for value in entry.get("point_fingerprints", []) if value
            ))[:500]
            prior_tested = set(
                str(value)[:64] for value in entry.get("prior_tested_point_fingerprints", [])
                if isinstance(value, str) and len(value) == 64
            )
            current_tested = set(
                str(value)[:64] for value in entry.get("tested_point_fingerprints", [])
                if isinstance(value, str) and len(value) == 64
            )
            completed_fingerprints = sorted(prior_tested | current_tested)
            tracking_truncated = bool(entry.get("tracking_truncated")) or len(point_fingerprints) < matched
            coverage_complete = (
                matched > 0
                and not tracking_truncated
                and all(value in set(completed_fingerprints) for value in point_fingerprints)
            )

            if "behavioral_anomaly" in outcomes:
                state = "behavioral_anomaly"
            elif outcomes.intersection(inconclusive_states):
                state = "inconclusive" if tested == 0 else "partially_assessed"
            elif coverage_complete:
                state = "assessed_no_anomaly"
            elif tested > 0 or prior_tested:
                state = "partially_assessed"
            elif matched > 0 and selected == 0:
                state = "matched_not_selected"
            else:
                state = str(entry.get("initial_state") or "no_matching_input")

            entry["result_state"] = state
            entry["coverage_complete"] = coverage_complete
            entry["tracking_truncated"] = tracking_truncated
            entry["tested_point_fingerprints"] = completed_fingerprints[:500]
            entry["input_fingerprint"] = str(entry.get("input_fingerprint") or hashlib.sha256(
                "|".join(sorted(point_fingerprints)).encode("utf-8", "replace")
            ).hexdigest())[:64]
            entry["evidence_fingerprint"] = str(
                entry.get("evidence_fingerprint") or entry.get("input_fingerprint") or ""
            )[:64]
            entry["last_tested_at"] = datetime.now(timezone.utc).isoformat() if tested > 0 else None
            entry.pop("point_fingerprints", None)
            entry.pop("prior_tested_point_fingerprints", None)
            entry.pop("outcomes", None)
            entry.pop("initial_state", None)
            output.append(entry)
        output.sort(key=lambda item: (
            -int(item.get("priority_score", 0) or 0),
            str(item.get("target_locator") or ""),
            str(item.get("task_id") or ""),
        ))
        return output[:300]

    @staticmethod
    def _prioritize_probes(probes, point, baseline):
        """Prioritize contract-breaking probes before low-information formatting changes."""
        field = point.get("context", {}).get("field", {})
        field = field if isinstance(field, dict) else {}
        declared = str(field.get("type") or field.get("format") or "").lower()
        content_type = str(baseline.get("content_type", ""))
        is_json_body = (
            str(point.get("input_location", "")).lower() == "body"
            and str(point.get("body_kind", "")).lower() == "json"
        )

        def score(item):
            kind = item[0]
            value = 0
            if is_json_body and kind.startswith("json_"):
                value += 8
            if declared in {"number", "integer", "decimal", "float", "int"}:
                if any(token in kind for token in ("numeric", "integer_to", "number_to")):
                    value += 6
            if declared in {"boolean", "bool", "checkbox"}:
                if "boolean" in kind or "toggle" in kind:
                    value += 6
            if declared in {"string", "text", "password"} and "to_string" not in kind:
                value += 1
            if isinstance(field.get("enum"), list) and "enum" in kind:
                value += 4
            if "json" in content_type and ("type" in kind or "null" in kind):
                value += 2
            if "unicode" in kind or "normalization" in kind:
                value += 1
            return -value

        return sorted(probes, key=score)

    @staticmethod
    def _prioritize_followup_probes(probes, signals, point, baseline):
        """Choose a second, independent experiment from the first observed response delta."""
        preferences = []
        signal_set = set(signals or [])
        if "json_contract_change" in signal_set:
            preferences.extend(("json_", "enum", "type", "null"))
        if "status_transition" in signal_set:
            preferences.extend(("numeric", "boolean", "empty", "enum", "quote"))
        if "redirect_target_change" in signal_set:
            preferences.extend(("separator", "whitespace", "empty", "shape"))
        if "access_control_policy_transition" in signal_set:
            preferences.extend(("enum", "boolean", "numeric", "shape"))
        if "cache_policy_transition" in signal_set:
            preferences.extend(("shape", "whitespace", "empty", "normalization"))
        if "security_header_transition" in signal_set:
            preferences.extend(("shape", "type", "enum", "empty"))
        if "material_body_change" in signal_set or "large_body_divergence" in signal_set:
            preferences.extend(("shape", "empty", "whitespace", "numeric", "enum"))

        if not preferences:
            preferences = ["shape", "numeric", "boolean", "empty", "enum", "quote"]

        def rank(item):
            kind = item[0]
            for index, token in enumerate(preferences):
                if token in kind:
                    return index
            return len(preferences)

        return sorted(probes, key=rank)

    def _reasoning_trace(self, point, baseline, anomaly, confirmed, outcome, verification=None):
        return {
            "endpoint": point.get("url"),
            "method": str(point.get("method", "GET")).upper(),
            "input": {
                "name": point.get("param"),
                "location": point.get("input_location", "query"),
                "body_kind": point.get("body_kind", "none"),
            },
            "inferred_contract": self._infer_input_contract(point, self._raw_baseline_value(point)),
            "baseline": {
                "status": baseline.get("status"),
                "content_type": baseline.get("content_type"),
                "json_shape": baseline.get("json_shape"),
                "response_hash": baseline.get("body_hash"),
            },
            "hypothesis": self._derive_hypotheses(anomaly.get("signals", []), point),
            "probe": {
                "transformation": anomaly.get("probe_kind"),
                "value_fingerprint": anomaly.get("probe_value"),
                "anomaly_score": anomaly.get("score"),
                "signals": anomaly.get("signals"),
                "independent_corroboration": bool(anomaly.get("independent_corroboration")),
            },
            "verification": verification or {},
            "adaptive_plan": (
                {
                    "task_ids": point["_adaptive_test_plan"].get("task_ids", [])[:5],
                    "families": point["_adaptive_test_plan"].get("families", [])[:5],
                    "priority_score": point["_adaptive_test_plan"].get("priority_score", 0),
                }
                if isinstance(point.get("_adaptive_test_plan"), dict) else {}
            ),
            "outcome": outcome,
            "confirmed_behavioral_anomaly": bool(confirmed),
            "security_vulnerability_confirmed": False,
        }

    @classmethod
    def _is_sensitive_input(cls, name, location):
        if location == "cookie":
            return True
        normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
        return any(part in normalized for part in cls._SENSITIVE_PARTS)

    def _raw_baseline_value(self, point):
        context = point.get("context", {})
        if point.get("input_location") == "body" and point.get("body_kind") == "json":
            field = context.get("field", {})
            field = field if isinstance(field, dict) else {}
            path = (
                context.get("json_path")
                or field.get("json_path")
                or point.get("json_path")
                or [point.get("param")]
            )
            value = self._get_nested_value(context.get("body_template", {}), path)
            if value == "":
                value = field.get("value", "")
            return value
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

    @staticmethod
    def _infer_input_contract(point, value):
        field = point.get("context", {}).get("field", {})
        field = field if isinstance(field, dict) else {}
        declared = str(field.get("type") or field.get("format") or "").lower()
        constraints = {
            key: field[key]
            for key in ("min", "max", "minimum", "maximum", "minLength", "maxLength", "enum", "pattern")
            if key in field
        }
        if isinstance(value, bool):
            inferred = "boolean"
        elif isinstance(value, int):
            inferred = "integer"
        elif isinstance(value, float):
            inferred = "number"
        elif isinstance(value, dict):
            inferred = "object"
        elif isinstance(value, list):
            inferred = "array"
        elif value is None:
            inferred = "null"
        elif isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
            inferred = "numeric_string"
        elif isinstance(value, str) and value.strip().lower() in {"true", "false", "yes", "no", "on", "off"}:
            inferred = "boolean_string"
        else:
            inferred = "string"
        return {
            "declared_type": declared or None,
            "observed_type": inferred,
            "length": len(value) if isinstance(value, str) else None,
            "constraints": constraints,
            "source": point.get("context", {}).get("source", "observed_request"),
        }

    @classmethod
    def _generate_probes(cls, value, point=None):
        """Synthesize harmless input transformations from the observed contract.

        These are data mutations, not exploit payloads: no command execution,
        time delays, script execution, database extraction, file access, or
        external callback is requested.
        """
        point = point or {}
        field = point.get("context", {}).get("field", {})
        field = field if isinstance(field, dict) else {}
        candidates = []

        def add(kind, candidate):
            if candidate == value:
                return
            if any(existing == candidate for _name, existing in candidates):
                return
            # Keep generated values small; oversized requests are never synthesized.
            if isinstance(candidate, str) and len(candidate.encode("utf-8", "replace")) > 256:
                return
            candidates.append((kind, candidate))

        if isinstance(value, bool):
            add("boolean_toggle", not value)
            add("boolean_alternate_representation", "false" if value else "true")
        elif isinstance(value, int) and not isinstance(value, bool):
            add("numeric_neighbor", value + 1)
            add("numeric_zero_boundary", 0)
            minimum = field.get("minimum", field.get("min"))
            maximum = field.get("maximum", field.get("max"))
            if isinstance(minimum, (int, float)) and value == minimum:
                add("numeric_declared_lower_boundary", value - 1)
            if isinstance(maximum, (int, float)) and value == maximum:
                add("numeric_declared_upper_boundary", value + 1)
        elif isinstance(value, float):
            if math.isfinite(value):
                add("numeric_precision_boundary", value + 0.1)
                add("numeric_zero_boundary", 0.0)
        elif isinstance(value, str):
            stripped = value.strip()
            if re.fullmatch(r"-?\d+", stripped or ""):
                number = int(stripped)
                add("numeric_string_neighbor", str(number + 1))
                add("numeric_string_zero_boundary", "0")
                add("numeric_string_negative_boundary", "-1")
            elif stripped.lower() in {"true", "false", "yes", "no", "on", "off"}:
                toggles = {
                    "true": "false", "false": "true", "yes": "no",
                    "no": "yes", "on": "off", "off": "on",
                }
                add("boolean_string_toggle", toggles[stripped.lower()])
            else:
                if value:
                    add("shape_preserving_substitution", cls._shape_preserving_string(value))
                    add("empty_boundary", "")
                    add("whitespace_boundary", " " + value + " ")
                    # Single delimiters expose parser/encoding boundaries without an
                    # executable expression or an attempt to extract application data.
                    add("quote_boundary", value + "'")
                    add("separator_boundary", value + "/")
                else:
                    add("empty_to_text_boundary", "x")
                    add("empty_to_numeric_boundary", "0")
                nfc = unicodedata.normalize("NFC", value)
                nfd = unicodedata.normalize("NFD", value)
                if nfc != nfd:
                    add("unicode_normalization_nfc", nfc)
                    add("unicode_normalization_nfd", nfd)
                max_length = field.get("maxLength")
                if isinstance(max_length, int) and 0 <= max_length < 255:
                    add("declared_length_boundary", "x" * (max_length + 1))
                elif value and len(value) <= 64:
                    add("observed_length_extension", value + ("x" * min(len(value), 16)))
        elif value is None:
            add("null_to_empty_boundary", "")
            add("null_to_text_boundary", "x")
        elif isinstance(value, list):
            add("array_cardinality_boundary", value[:1])
        elif isinstance(value, dict):
            # Preserve the observed schema; reorder keys rather than inventing a
            # new object with unknown side effects.
            add("object_key_order_variation", dict(reversed(list(value.items()))))

        # JSON APIs preserve primitive types. A type-boundary probe is therefore
        # more informative than merely stringifying every value.
        is_json_body = (
            str(point.get("input_location", "")).lower() == "body"
            and str(point.get("body_kind", "")).lower() == "json"
        )
        declared_type = str(field.get("type") or field.get("format") or "").lower()

        if is_json_body:
            if isinstance(value, str):
                stripped = value.strip()
                if re.fullmatch(r"-?\d+", stripped or ""):
                    add("json_string_to_integer", int(stripped))
                elif re.fullmatch(r"-?(?:\d+\.\d*|\d*\.\d+)", stripped or ""):
                    add("json_string_to_number", float(stripped))
                if stripped.lower() in {"true", "false"}:
                    add("json_string_to_boolean", stripped.lower() == "true")
                else:
                    add("json_string_to_null", None)
            elif isinstance(value, bool):
                add("json_boolean_to_string", "true" if value else "false")
                add("json_boolean_to_null", None)
            elif isinstance(value, int) and not isinstance(value, bool):
                add("json_integer_to_string", str(value))
                add("json_integer_to_null", None)
            elif isinstance(value, float) and math.isfinite(value):
                add("json_number_to_string", str(value))
                add("json_number_to_null", None)
            elif value is None:
                add("json_null_to_string", "x")
                add("json_null_to_boolean", False)
            elif isinstance(value, list):
                add("json_array_to_null", None)
            elif isinstance(value, dict):
                add("json_object_to_null", None)

        enum_values = field.get("enum")
        if isinstance(enum_values, list):
            for candidate in enum_values:
                if candidate != value:
                    add("declared_enum_alternative", candidate)
                    break

        return candidates

    @classmethod
    def _derive_hypotheses(cls, signals, point):
        """Translate observed response deltas into testable, non-exploit hypotheses."""
        hypotheses = []
        mapping = {
            "status_transition": "input_validation_or_server_error_branch",
            "redirect_target_change": "routing_or_redirect_policy_branch",
            "content_type_change": "response_dispatch_or_serializer_branch",
            "json_contract_change": "input_type_or_schema_dispatch_branch",
            "material_body_change": "input_dependent_content_or_business_rule",
            "large_body_divergence": "conditional_response_content",
            "response_size_shift": "response_boundary_or_filtering_difference",
            "access_control_policy_transition": "authentication_or_cross_origin_policy_branch",
            "cache_policy_transition": "cache_variance_or_cache_key_behavior",
            "security_header_transition": "input_dependent_security_header_policy",
        }
        for signal in signals or []:
            hypothesis = mapping.get(signal)
            if hypothesis and hypothesis not in hypotheses:
                hypotheses.append(hypothesis)
        if not hypotheses:
            hypotheses.append("unclassified_input_dependent_behavior")
        location = str(point.get("input_location", "query")).lower()
        if location in {"body", "path", "header", "cookie"}:
            hypotheses.append(f"{location}_specific_input_handling")
        return hypotheses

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
        # Keep security-relevant response metadata but never retain cookie values.
        policy_headers = {
            "access_control_allow_origin": str(headers.get("Access-Control-Allow-Origin", "") or "").strip().lower()[:160],
            "access_control_allow_credentials": str(headers.get("Access-Control-Allow-Credentials", "") or "").strip().lower(),
            "www_authenticate_present": bool(headers.get("WWW-Authenticate")),
            "cache_control": str(headers.get("Cache-Control", "") or "").strip().lower()[:160],
            "content_security_policy_present": bool(headers.get("Content-Security-Policy")),
            "x_frame_options": str(headers.get("X-Frame-Options", "") or "").strip().lower()[:80],
            "referrer_policy": str(headers.get("Referrer-Policy", "") or "").strip().lower()[:80],
            "permissions_policy_present": bool(headers.get("Permissions-Policy")),
            "allow": str(headers.get("Allow", "") or "").strip().lower()[:120],
        }
        return {
            "status": int(getattr(response, "status_code", 0) or 0),
            "location": location,
            "content_type": content_type,
            "policy_headers": policy_headers,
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

        left_policy = left.get("policy_headers", {})
        right_policy = right.get("policy_headers", {})
        auth_keys = (
            "access_control_allow_origin",
            "access_control_allow_credentials",
            "www_authenticate_present",
        )
        if any(left_policy.get(key) != right_policy.get(key) for key in auth_keys):
            score += 0.14
            signals.append("access_control_policy_transition")

        if left_policy.get("cache_control") != right_policy.get("cache_control"):
            score += 0.08
            signals.append("cache_policy_transition")

        security_keys = (
            "content_security_policy_present", "x_frame_options",
            "referrer_policy", "permissions_policy_present", "allow",
        )
        if any(left_policy.get(key) != right_policy.get(key) for key in security_keys):
            score += 0.08
            signals.append("security_header_transition")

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
                "independent_probe_corroboration": bool(anomaly.get("independent_corroboration")),
            },
            "finding_type": "unclassified_behavioral_candidate",
            "candidate_only": True,
            "confirmation": anomaly.get("confirmation", {}),
            "inferred_hypotheses": self._derive_hypotheses(anomaly.get("signals", []), point),
            "security_vulnerability_confirmed": False,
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
            confidence=(
                0.60 if anomaly.get("independent_corroboration")
                else 0.45 if anomaly.get("confirmation", {}).get("confirmed_behavioral_anomaly")
                else 0.30
            ),
        )
