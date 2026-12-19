"""RQ worker entry point for durable scan execution."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def _setup_retry_policy():
    """Return the bounded RQ retry policy used only before scan execution starts."""
    from rq import Retry

    try:
        max_retries = min(max(int(os.getenv("SCAN_SETUP_RETRY_MAX", "2")), 0), 5)
    except (TypeError, ValueError):
        max_retries = 2
    if max_retries <= 0:
        return None

    raw_intervals = os.getenv("SCAN_SETUP_RETRY_INTERVALS_SECONDS", "15,60")
    try:
        intervals = [
            min(max(int(token.strip()), 0), 3600)
            for token in raw_intervals.split(",")
            if token.strip()
        ]
    except (TypeError, ValueError):
        intervals = [15, 60]
    if not intervals:
        intervals = [15, 60]
    while len(intervals) < max_retries:
        intervals.append(intervals[-1])

    return Retry(max=max_retries, interval=intervals[:max_retries])


def _is_transient_bootstrap_error(exc: Exception) -> bool:
    """Retry only dependency connectivity errors before any target module starts."""
    from redis.exceptions import RedisError
    from sqlalchemy.exc import DisconnectionError, InterfaceError, OperationalError

    return isinstance(
        exc,
        (
            RedisError,
            OperationalError,
            DisconnectionError,
            InterfaceError,
        ),
    )


def _mark_scan_retry_pending(app, scan_id: str, message: str, connection=None) -> None:
    """Keep the row queued and retain encrypted options while RQ schedules a retry."""
    import scanner
    from .models import Scan

    safe_message = _redact_worker_error(message)
    if app is not None:
        try:
            with app.app_context():
                scan = scanner.db.session.get(Scan, scan_id)
                if scan is not None:
                    scan.status = "queued"
                    if scan.results:
                        try:
                            results = json.loads(scan.results)
                        except (json.JSONDecodeError, TypeError):
                            results = {}
                        if isinstance(results, dict):
                            stats = results.get("scan_stats")
                            if not isinstance(stats, dict):
                                stats = {}
                            stats["status"] = "queued"
                            stats["worker_retry_pending"] = True
                            stats["worker_retry_reason"] = safe_message
                            results["scan_stats"] = stats
                            scan.results = json.dumps(results, ensure_ascii=False)
                    scanner.db.session.commit()
        except Exception:
            try:
                with app.app_context():
                    scanner.db.session.rollback()
            except Exception:
                pass
            logger.warning(
                "Could not persist queued retry state for scan %s; preserving the existing database row.",
                scan_id,
                exc_info=True,
            )

    redis_connection = connection or scanner.redis_client
    if redis_connection is None:
        try:
            from .queueing import _rq_connection
            redis_connection = _rq_connection()
        except Exception:
            redis_connection = None

    if redis_connection is not None:
        try:
            pipe = redis_connection.pipeline()
            pipe.hset(f"scan:{scan_id}", mapping={
                "status": "queued",
                "phase": "Retry Scheduled",
                "retry_pending": "1",
                "retry_reason": safe_message[:300],
            })
            pipe.rpush(
                f"scan_log:{scan_id}",
                "[QUEUE RETRY] Transient worker bootstrap dependency failure; "
                "the encrypted scan options are retained for a bounded retry."
            )
            pipe.ltrim(f"scan_log:{scan_id}", -200, -1)
            pipe.execute()
        except Exception:
            logger.warning(
                "Could not publish retry state for scan %s; RQ remains responsible for scheduling.",
                scan_id,
                exc_info=True,
            )


def _redact_worker_error(message: str) -> str:
    """Compatibility wrapper around the shared diagnostic redactor."""
    from .utils import redact_sensitive_text

    return redact_sensitive_text(message, max_length=500)


def _start_worker_heartbeat(connection, scan_id: str):
    """Publish a lightweight liveness heartbeat while a scan worker is executing."""
    try:
        interval = min(max(float(os.getenv("SCAN_WORKER_HEARTBEAT_INTERVAL_SECONDS", "15")), 2.0), 60.0)
    except (TypeError, ValueError):
        interval = 15.0

    stop_event = threading.Event()
    started_at = time.time()
    try:
        connection.hsetnx(f"scan:{scan_id}", "worker_started_at_epoch", started_at)
        connection.hset(f"scan:{scan_id}", mapping={
            "heartbeat_at_epoch": started_at,
            "heartbeat_sequence": 0,
            "worker_pid": os.getpid(),
            "heartbeat_interval_seconds": interval,
        })
    except Exception:
        logger.warning("Unable to publish initial worker heartbeat for scan %s.", scan_id, exc_info=True)

    def pulse():
        sequence = 0
        while not stop_event.wait(interval):
            sequence += 1
            try:
                connection.hset(f"scan:{scan_id}", mapping={
                    "heartbeat_at_epoch": time.time(),
                    "heartbeat_sequence": sequence,
                    "worker_pid": os.getpid(),
                })
            except Exception:
                # A transient telemetry failure must not crash or replay target execution.
                logger.warning("Worker heartbeat update failed for scan %s.", scan_id, exc_info=True)

    thread = threading.Thread(
        target=pulse,
        name=f"scan-heartbeat-{str(scan_id)[:8]}",
        daemon=True,
    )
    thread.start()
    return stop_event, thread


def _update_critical_route_audit(app, child_scan_id: str, options: dict | None, status: str) -> bool:
    """Update the parent consent record with a bounded, evidence-free completion summary."""
    if app is None:
        return False
    options = options if isinstance(options, dict) else {}
    parent_scan_id = str(options.get("critical_route_parent_scan_id") or "")
    route_asset_key = str(options.get("critical_route_asset_key") or "")

    terminal_status = str(status or "").casefold()
    if terminal_status not in {"completed", "partial", "error", "aborted"}:
        return False

    import scanner
    from .models import Scan

    try:
        with app.app_context():
            child = scanner.db.session.get(Scan, str(child_scan_id))
            if child is None:
                return False
            try:
                child_results = json.loads(child.results or "{}")
            except (json.JSONDecodeError, TypeError):
                child_results = {}
            if not isinstance(child_results, dict):
                child_results = {}
            consent_metadata = child_results.get("critical_route_test", {})
            if not isinstance(consent_metadata, dict):
                consent_metadata = {}
            parent_scan_id = parent_scan_id or str(consent_metadata.get("parent_scan_id") or "")
            route_asset_key = route_asset_key or str(consent_metadata.get("route_asset_key") or "")
            if not parent_scan_id or not route_asset_key:
                return False
            parent = scanner.db.session.execute(
                scanner.db.select(Scan)
                .where(Scan.id == parent_scan_id)
                .with_for_update()
            ).scalar_one_or_none()
            if parent is None or int(child.user_id) != int(parent.user_id):
                return False

            try:
                parent_results = json.loads(parent.results or "{}")
            except (json.JSONDecodeError, TypeError):
                parent_results = {}
            if not isinstance(parent_results, dict):
                parent_results = {}
            entries = parent_results.get("critical_route_active_tests", [])
            if not isinstance(entries, list):
                return False

            entry = next(
                (
                    item for item in reversed(entries)
                    if isinstance(item, dict)
                    and str(item.get("scan_id") or "") == str(child_scan_id)
                    and str(item.get("route_asset_key") or "") == route_asset_key
                ),
                None,
            )
            if entry is None:
                return False

            stats = child_results.get("scan_stats", {})
            if not isinstance(stats, dict):
                stats = {}

            try:
                finding_count = len(child_results.get("vulnerabilities", []) or [])
            except TypeError:
                finding_count = 0

            def safe_counter(value):
                try:
                    return max(0, min(int(value or 0), 10_000_000))
                except (TypeError, ValueError, OverflowError):
                    return 0

            entry["status"] = terminal_status
            entry["completed_at"] = datetime.now(timezone.utc).isoformat()
            entry["result_summary"] = {
                "scan_status": terminal_status,
                "finding_count": safe_counter(finding_count),
                "requests_made": safe_counter(stats.get("requests_made")),
                "requests_blocked": safe_counter(stats.get("requests_blocked")),
                "duration": str(stats.get("duration") or "")[:80],
                "module_execution_completeness": str(
                    stats.get("module_execution_completeness") or ""
                )[:24],
                "overall_coverage_completeness": str(
                    stats.get("overall_coverage_completeness") or ""
                )[:24],
            }
            if terminal_status == "error":
                worker_error = str(stats.get("worker_error") or "")
                entry["error_type"] = worker_error.split(":", 1)[0][:80] if worker_error else "WorkerError"
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            _refresh_critical_route_batch_summary(parent_results, entry.get("batch_id"))
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            scanner.db.session.commit()
            return True
    except Exception:
        try:
            with app.app_context():
                scanner.db.session.rollback()
        except Exception:
            pass
        logger.exception(
            "Unable to update critical-route authorization audit for child scan %s",
            child_scan_id,
        )
        return False


def _refresh_critical_route_batch_summary(parent_results: dict, batch_id=None) -> dict:
    """Recompute the visible batch status from durable per-route audit entries."""
    batch = parent_results.get("critical_route_batch")
    if not isinstance(batch, dict):
        return {}
    if batch_id and str(batch.get("batch_id") or "") != str(batch_id):
        return batch

    entries = parent_results.get("critical_route_active_tests", [])
    if not isinstance(entries, list):
        entries = []
    batch_entries = [
        item for item in entries
        if isinstance(item, dict)
        and str(item.get("batch_id") or "") == str(batch.get("batch_id") or "")
    ]
    statuses = [str(item.get("status") or "unknown").casefold() for item in batch_entries]
    pending = sum(status in {"queued", "running", "started", "scanning"} for status in statuses)
    completed = sum(status in {"completed", "partial"} for status in statuses)
    failed = sum(status in {"error", "aborted", "queue_failed"} for status in statuses)
    skipped = sum(status == "skipped" for status in statuses)
    enqueued = sum(
        status in {"queued", "running", "started", "scanning", "completed", "partial"}
        for status in statuses
    )
    batch["counts"] = {
        "routes_discovered": max(0, int(batch.get("routes_discovered") or 0)),
        "routes_eligible": max(0, int(batch.get("routes_eligible") or 0)),
        "routes_enqueued": enqueued,
        "routes_completed": completed,
        "routes_failed": failed,
        "routes_skipped": skipped,
        "routes_pending": pending,
    }
    if pending:
        active = any(status in {"running", "started", "scanning"} for status in statuses)
        batch["status"] = "running" if active else "queued"
    elif failed:
        batch["status"] = "partial" if completed or skipped else "failed"
    elif completed and skipped:
        batch["status"] = "partial"
    elif completed:
        batch["status"] = "completed"
    elif skipped:
        batch["status"] = "skipped"
    elif batch.get("reason_code"):
        batch["status"] = "skipped"
    else:
        batch["status"] = "no_eligible_routes"
    batch["updated_at"] = datetime.now(timezone.utc).isoformat()
    return batch


def _queue_critical_route_batch(app, parent_scan_id: str, options: dict | None) -> dict | None:
    """Queue bounded child scans for eligible routes after a separately authorized scan.

    The parent scan is never held open for operator input. Each child remains
    restricted to one graph-inventoried route and uses the central network and
    non-destructive request policies.
    """
    options = options if isinstance(options, dict) else {}
    if options.get("critical_route_batch_authorized") is not True:
        return None

    import scanner
    from . import db
    from .models import Scan
    from .site_intelligence import build_application_graph
    from .critical_route_testing import (
        CriticalRouteTestError,
        build_critical_route_batch_plan,
    )
    from .queueing import enqueue_scan
    from .utils import validate_scan_options

    with app.app_context():
        parent = db.session.get(Scan, str(parent_scan_id))
        if parent is None:
            return None
        try:
            parent_results = json.loads(parent.results or "{}")
        except (json.JSONDecodeError, TypeError):
            parent_results = {}
        if not isinstance(parent_results, dict):
            parent_results = {}

        existing = parent_results.get("critical_route_batch")
        if (
            isinstance(existing, dict)
            and existing.get("batch_id")
            and existing.get("status") not in {"awaiting_discovery", "not_authorized"}
        ):
            return existing

        batch_id = str((existing or {}).get("batch_id") or uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        batch = {
            "version": 1,
            "batch_id": batch_id,
            "requested": True,
            "authorized": True,
            "authorized_by_user_id": int(parent.user_id),
            "authorized_at": str(
                options.get("critical_route_batch_authorized_at") or now
            )[:48],
            "acknowledgement_version": str(
                options.get("critical_route_batch_acknowledgement_version")
                or "critical-route-batch-v1"
            )[:48],
            "execution_profile": "bounded_read_only_exact_route_tests",
            "allowed_http_methods": [
                "GET", "HEAD", "OPTIONS",
                "POST only with explicit read-only API/form contract evidence",
            ],
            "max_routes": 5,
            "max_network_operations_per_route": 100,
            "status": "discovering",
            "reason_code": "",
            "routes_discovered": 0,
            "routes_eligible": 0,
            "created_at": now,
            "updated_at": now,
        }
        parent_results["critical_route_batch"] = batch

        if str(parent.status or "").casefold() not in {"completed", "partial"}:
            batch.update({
                "status": "skipped",
                "reason_code": "parent_scan_not_terminal_success",
                "reason": "The source scan did not reach a completed or partial terminal state.",
            })
            _refresh_critical_route_batch_summary(parent_results, batch_id)
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            db.session.commit()
            return batch

        # Build the route-test graph from THIS scan's own persisted discovery
        # context. Do not require SiteProfile.last_scan_id == parent.id: partial
        # scans intentionally preserve the previous trusted profile and therefore
        # may not advance that pointer. A complete structural graph is sufficient
        # for bounded route checks even when unrelated scanner modules ended partial.
        try:
            graph = build_application_graph(
                parent.target_url,
                options,
                parent_results,
            )
        except Exception as exc:
            logger.exception(
                "Unable to build current-scan route-test graph for %s",
                parent_scan_id,
            )
            batch.update({
                "status": "skipped",
                "reason_code": "current_scan_graph_build_failed",
                "reason": f"Current scan discovery data could not be mapped ({type(exc).__name__}).",
            })
            _refresh_critical_route_batch_summary(parent_results, batch_id)
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            db.session.commit()
            return batch

        if not isinstance(graph, dict):
            graph = {}
        canonical_origin = str(graph.get("origin") or "").strip()
        if not canonical_origin:
            batch.update({
                "status": "skipped",
                "reason_code": "current_scan_graph_origin_missing",
                "reason": "The current scan graph did not contain a validated HTTP origin.",
            })
            _refresh_critical_route_batch_summary(parent_results, batch_id)
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            db.session.commit()
            return batch
        graph_nodes = graph.get("nodes", [])
        if not isinstance(graph_nodes, list):
            graph_nodes = []
        route_candidates = [
            node for node in graph_nodes
            if isinstance(node, dict)
            and node.get("type") in {"route", "api_endpoint"}
            and isinstance(node.get("attributes"), dict)
            and node["attributes"].get("route_risk") in {"critical", "high"}
        ]
        batch["routes_discovered"] = len(route_candidates)

        completeness = graph.get("completeness", {})
        if not isinstance(completeness, dict) or completeness.get("complete") is not True:
            batch.update({
                "status": "skipped",
                "reason_code": "application_graph_incomplete",
                "reason": "The current scan produced a partial or unvalidated application map. Active route tests remain disabled.",
            })
            active_entries = parent_results.setdefault("critical_route_active_tests", [])
            if not isinstance(active_entries, list):
                active_entries = []
                parent_results["critical_route_active_tests"] = active_entries
            for node in route_candidates[:100]:
                attributes = node.get("attributes", {})
                active_entries.append({
                    "batch_id": batch_id,
                    "source_scan_id": str(parent.id),
                    "route_asset_key": str(node.get("key") or "")[:180],
                    "route_locator": str(node.get("locator") or "")[:2048],
                    "route_risk": str(attributes.get("route_risk") or "")[:24],
                    "status": "skipped",
                    "reason_code": "application_graph_incomplete",
                    "reason": "A complete validated map is required before active testing.",
                })
            _refresh_critical_route_batch_summary(parent_results, batch_id)
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            db.session.commit()
            return batch

        try:
            plan = build_critical_route_batch_plan(
                graph,
                canonical_origin,
                max_routes=5,
            )
        except CriticalRouteTestError as exc:
            batch.update({
                "status": "skipped",
                "reason_code": "route_plan_rejected",
                "reason": str(exc)[:180],
            })
            _refresh_critical_route_batch_summary(parent_results, batch_id)
            parent.results = json.dumps(parent_results, ensure_ascii=False)
            db.session.commit()
            return batch

        batch["routes_discovered"] = int(plan.get("routes_discovered") or 0)
        batch["routes_eligible"] = int(plan.get("routes_eligible_before_limit") or 0)
        batch["routes_selected"] = int(plan.get("routes_selected") or 0)
        batch["reason_code"] = "no_eligible_routes" if not plan.get("eligible") else ""
        batch["reason"] = (
            "No inventoried critical/high route passed the read-only route policy."
            if not plan.get("eligible") else ""
        )
        active_entries = parent_results.setdefault("critical_route_active_tests", [])
        if not isinstance(active_entries, list):
            active_entries = []
            parent_results["critical_route_active_tests"] = active_entries

        for skipped in plan.get("skipped", []):
            active_entries.append({
                "batch_id": batch_id,
                "source_scan_id": str(parent.id),
                "route_asset_key": str(skipped.get("route_key") or "")[:180],
                "route_locator": str(skipped.get("route_locator") or "")[:2048],
                "route_risk": str(skipped.get("route_risk") or "")[:24],
                "status": "skipped",
                "reason_code": str(skipped.get("reason_code") or "route_not_eligible")[:80],
                "reason": str(skipped.get("reason") or "")[:180],
            })

        queued_children = []
        for item in plan.get("eligible", []):
            selected = item.get("selected", {})
            route_key = str(item.get("route_key") or "")
            target_url = str(selected.get("locator") or item.get("route_locator") or "")
            try:
                child_options = validate_scan_options({
                    "target_url": target_url,
                    "authorization": True,
                    "thread_count": 5,
                    "max_depth": 1,
                    "timeout": 10,
                    "max_network_operations": 100,
                    "max_duration_seconds": 180,
                    "max_cpu_seconds": 120,
                    "max_memory_mb": 256,
                    "scope_domains": str(selected.get("host") or ""),
                    "scope_paths": [str(selected.get("request_path") or "/")],
                    "site_intelligence_enabled": False,
                    "modules": [
                        "UniversalCrawlerModule",
                        "UniversalApplicationSurfaceModule",
                        "SQLInjectionModuleV5",
                        "XSSModuleV5",
                        "AdaptiveBehaviorModule",
                        "SecurityHeadersModule",
                        "InformationDisclosureModule",
                    ],
                })
            except Exception as exc:
                active_entries.append({
                    "batch_id": batch_id,
                    "source_scan_id": str(parent.id),
                    "route_asset_key": route_key[:180],
                    "route_locator": str(item.get("route_locator") or "")[:2048],
                    "route_risk": str(item.get("route_risk") or "")[:24],
                    "status": "skipped",
                    "reason_code": "child_scan_options_rejected",
                    "reason": f"Child scan options were rejected ({type(exc).__name__}).",
                })
                continue

            child_scan_id = str(uuid.uuid4())
            child_options.update({
                "assessment_mode": "adaptive",
                "scope_paths": [str(selected.get("request_path") or "/")],
                "scope_hosts_exact": True,
                "async_crawl": False,
                "dynamic_analysis": "off",
                "site_intelligence_enabled": False,
                "adaptive_discovery": True,
                "critical_route_test": True,
                # POST remains available to route engines only when the graph
                # proves that operation/form is read-only. The central request
                # policy re-checks this claim for every submitted POST request.
                "require_explicit_read_only_post": True,
                "critical_route_parent_scan_id": str(parent.id),
                "critical_route_asset_key": route_key,
                "critical_route_batch_id": batch_id,
                "critical_route_inputs": [
                    form for form in selected.get("observed_forms", [])
                    if isinstance(form, dict)
                    and (
                        str(form.get("method") or "").upper() == "GET"
                        or (
                            str(form.get("method") or "").upper() == "POST"
                            and form.get("read_only") is True
                        )
                    )
                ],
                "critical_route_post_contract": selected.get("post_contract", {}),
                "critical_route_allowed_methods": list(selected.get("allowed_methods") or []),
            })
            child_scan = Scan(
                id=child_scan_id,
                target_url=target_url,
                user_id=parent.user_id,
                status="queued",
                results=json.dumps({
                    "scan_id": child_scan_id,
                    "target": target_url,
                    "critical_route_test": {
                        "parent_scan_id": str(parent.id),
                        "route_asset_key": route_key,
                        "batch_id": batch_id,
                    },
                }, ensure_ascii=False),
            )
            audit_entry = {
                "scan_id": child_scan_id,
                "batch_id": batch_id,
                "source_scan_id": str(parent.id),
                "route_asset_key": route_key,
                "route_locator": str(item.get("route_locator") or "")[:2048],
                "route_risk": str(item.get("route_risk") or "")[:24],
                "route_risk_categories": list(item.get("route_risk_categories") or [])[:12],
                "authorized_by_user_id": int(parent.user_id),
                "authorized_at": batch["authorized_at"],
                "authorization_basis": "user_explicit_critical_route_batch_opt_in",
                "acknowledgement_version": batch["acknowledgement_version"],
                "execution_profile": "bounded_read_only_exact_route_tests",
                "scope": {
                    "host": str(selected.get("host") or "")[:255],
                    "exact_path": str(selected.get("request_path") or "/")[:2048],
                    "allowed_methods": list(selected.get("allowed_methods") or []),
                    "post_requires_read_only_contract": True,
                    "max_network_operations": 100,
                    "max_duration_seconds": 180,
                },
                "status": "queued",
            }
            active_entries.append(audit_entry)
            db.session.add(child_scan)
            queued_children.append((child_scan, audit_entry, child_options))

        batch["status"] = "queued" if queued_children else "skipped"
        if not queued_children and not batch.get("reason_code"):
            batch["reason_code"] = "no_eligible_routes"
            batch["reason"] = "No inventoried route passed the safe batch-test policy."
        batch["updated_at"] = datetime.now(timezone.utc).isoformat()
        parent.results = json.dumps(parent_results, ensure_ascii=False)
        db.session.commit()

        for child_scan, audit_entry, child_options in queued_children:
            try:
                enqueue_scan(
                    child_scan.id,
                    child_scan.target_url,
                    str(parent.user_id),
                    child_options,
                )
            except Exception as exc:
                logger.exception(
                    "Unable to queue authorized critical-route child scan %s",
                    child_scan.id,
                )
                db.session.rollback()
                child_scan.status = "error"
                parent = db.session.execute(
                    db.select(Scan)
                    .where(Scan.id == str(parent_scan_id))
                    .with_for_update()
                ).scalar_one_or_none()
                if parent is not None:
                    try:
                        latest_results = json.loads(parent.results or "{}")
                    except (json.JSONDecodeError, TypeError):
                        latest_results = {}
                    if not isinstance(latest_results, dict):
                        latest_results = {}
                    latest_entries = latest_results.get("critical_route_active_tests", [])
                    for latest_entry in latest_entries if isinstance(latest_entries, list) else []:
                        if (
                            isinstance(latest_entry, dict)
                            and str(latest_entry.get("scan_id") or "") == str(child_scan.id)
                        ):
                            latest_entry["status"] = "queue_failed"
                            latest_entry["reason_code"] = "child_queue_failed"
                            latest_entry["error_type"] = type(exc).__name__[:80]
                            break
                    _refresh_critical_route_batch_summary(latest_results, batch_id)
                    parent.results = json.dumps(latest_results, ensure_ascii=False)
                    db.session.commit()

        # Read the latest parent JSON under a row lock: a child worker may have
        # already completed while the remaining children were being enqueued.
        parent = db.session.execute(
            db.select(Scan)
            .where(Scan.id == str(parent_scan_id))
            .with_for_update()
        ).scalar_one_or_none()
        if parent is not None:
            try:
                latest_results = json.loads(parent.results or "{}")
            except (json.JSONDecodeError, TypeError):
                latest_results = {}
            if not isinstance(latest_results, dict):
                latest_results = {}
            _refresh_critical_route_batch_summary(latest_results, batch_id)
            parent.results = json.dumps(latest_results, ensure_ascii=False)
            db.session.commit()
            parent_results = latest_results
            batch = parent_results.get("critical_route_batch", batch)

        logger.info(
            "Critical-route batch summary %s",
            json.dumps({
                "parent_scan_id": str(parent.id),
                "batch_id": batch_id,
                "status": batch.get("status"),
                "counts": batch.get("counts", {}),
            }, ensure_ascii=False, sort_keys=True),
        )
        return batch


def _set_scan_error(app, scan_id: str, message: str):
    """Mark a failed worker without overwriting any snapshots/findings already saved."""
    import scanner
    from .models import Scan

    safe_message = _redact_worker_error(message)
    try:
        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            if scan:
                try:
                    results = json.loads(scan.results or "{}")
                    if not isinstance(results, dict):
                        results = {}
                except (json.JSONDecodeError, TypeError):
                    results = {}

                results.setdefault("scan_id", scan_id)
                results.setdefault("target", scan.target_url)
                results.setdefault("scan_time", datetime.now(timezone.utc).isoformat())
                results.setdefault("vulnerabilities", [])
                results.setdefault("risk_score", 0)
                stats = results.get("scan_stats")
                if not isinstance(stats, dict):
                    stats = {}
                stats["status"] = "error"
                stats["terminal_outcome"] = "failed"
                stats["termination"] = {
                    "reason_code": "worker_execution_error",
                    "reason": safe_message[:300],
                    "recorded_at": datetime.now(timezone.utc).isoformat(),
                }
                stats["worker_error"] = safe_message
                results["scan_stats"] = stats
                try:
                    from .engine_contracts import finalize_pipeline
                    pipeline = finalize_pipeline(
                        results,
                        "failed",
                        reason_code="worker_execution_error",
                        reason=safe_message,
                    )
                    pipeline["status"] = "failed"
                except Exception:
                    logger.exception("Unable to close the pipeline ledger after worker failure.")

                scan.status = "error"
                scan.results = json.dumps(results, ensure_ascii=False)
                scanner.db.session.commit()
    except Exception:
        logger.exception("Unable to persist worker error for scan %s", scan_id)

    try:
        if scanner.redis_client:
            pipe = scanner.redis_client.pipeline()
            pipe.hset(f"scan:{scan_id}", mapping={
                "status": "error",
                "phase": "Worker Error",
                "finished_at_epoch": time.time(),
            })
            pipe.rpush(
                f"scan_log:{scan_id}",
                f"[WORKER ERROR] {safe_message[:300]}"
            )
            pipe.ltrim(f"scan_log:{scan_id}", -200, -1)
            pipe.execute()
    except Exception:
        logger.exception("Unable to publish worker error for scan %s", scan_id)


def run_scan_job(scan_id: str):
    """Execute one durable scan job.

    Only transient Redis/PostgreSQL bootstrap faults are retried, and only
    before the scanner starts. Once target execution begins, the job is never
    replayed automatically: a crash or failure is reconciled as error while
    preserving the last PostgreSQL snapshot.
    """
    os.environ.setdefault("SCANNER_ROLE", "worker")

    import scanner
    from . import create_app
    from .models import Scan
    from .queueing import decrypt_scan_options, payload_key

    app = None
    connection = None
    scanner_instance = None
    resource_monitor = None
    heartbeat_stop = None
    heartbeat_thread = None
    scan_started = False
    preserve_encrypted_payload = False
    options = {}

    try:
        app = create_app()
        connection = scanner.redis_client
        if connection is None:
            from redis.exceptions import ConnectionError as RedisConnectionError
            raise RedisConnectionError("Redis is unavailable inside scan worker.")

        state = connection.hgetall(f"scan:{scan_id}") or {}
        if state.get("status") == "aborted":
            with app.app_context():
                scan = scanner.db.session.get(Scan, scan_id)
                if scan:
                    try:
                        previous = json.loads(scan.results or "{}")
                    except (json.JSONDecodeError, TypeError):
                        previous = {}
                    if not isinstance(previous, dict):
                        previous = {}
                    consent_metadata = previous.get("critical_route_test")
                    scan.status = "aborted"
                    aborted_results = {
                        "scan_id": scan_id,
                        "target": scan.target_url,
                        "scan_time": datetime.now(timezone.utc).isoformat(),
                        "vulnerabilities": [],
                        "risk_score": 0,
                        "scan_stats": {
                            "status": "aborted",
                            "reason": "Cancelled before worker start",
                        },
                    }
                    if isinstance(consent_metadata, dict):
                        aborted_results["critical_route_test"] = consent_metadata
                        options = {
                            "critical_route_parent_scan_id": consent_metadata.get("parent_scan_id"),
                            "critical_route_asset_key": consent_metadata.get("route_asset_key"),
                        }
                    aborted_results["scan_stats"]["terminal_outcome"] = "cancelled"
                    aborted_results["scan_stats"]["termination"] = {
                        "reason_code": "cancelled_before_worker_start",
                        "reason": "The scan was cancelled before a worker began execution.",
                        "recorded_at": datetime.now(timezone.utc).isoformat(),
                    }
                    try:
                        from .engine_contracts import finalize_pipeline
                        pipeline = finalize_pipeline(
                            aborted_results,
                            "cancelled",
                            reason_code="cancelled_before_worker_start",
                            reason="The scan was cancelled before a worker began execution.",
                        )
                    except Exception:
                        logger.exception("Unable to close the pipeline ledger for a queued cancellation.")
                    scan.results = json.dumps(aborted_results, ensure_ascii=False)
                    scanner.db.session.commit()
            _update_critical_route_audit(app, scan_id, options, "aborted")
            return {"scan_id": scan_id, "status": "aborted"}

        # Start liveness telemetry before decrypting the job payload or building
        # the scanner so startup stalls and worker crashes are also observable.
        heartbeat_stop, heartbeat_thread = _start_worker_heartbeat(connection, scan_id)

        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            if scan is None:
                raise RuntimeError(f"Scan record {scan_id} does not exist.")

            encrypted = connection.get(payload_key(scan_id))
            if not encrypted:
                raise RuntimeError("Encrypted scan options are missing or expired.")
            options = decrypt_scan_options(encrypted)
            target_url = scan.target_url

        from .scanner_core import EthicalSecurityScannerV7
        from .resource_monitor import ScanResourceMonitor

        scanner_instance = EthicalSecurityScannerV7(app, target_url, scan_id, options)
        batch_authorized = options.get("critical_route_batch_authorized") is True
        scanner_results = getattr(scanner_instance, "results", None)
        if isinstance(scanner_results, dict):
            if options.get("critical_route_test") is True:
                # Child reports carry their parent/path audit metadata, not a second
                # batch-consent panel that could imply another authorization is needed.
                scanner_results["critical_route_test"] = {
                    "parent_scan_id": str(options.get("critical_route_parent_scan_id") or ""),
                    "route_asset_key": str(options.get("critical_route_asset_key") or ""),
                    "batch_id": str(options.get("critical_route_batch_id") or ""),
                    "execution_profile": "bounded_contract_aware_active_tests",
                }
            else:
                scanner_results["critical_route_batch"] = {
                    "version": 1,
                    "requested": batch_authorized,
                    "authorized": batch_authorized,
                    "authorized_at": (
                        str(options.get("critical_route_batch_authorized_at") or "")[:48]
                        if batch_authorized else None
                    ),
                    "acknowledgement_version": (
                        str(options.get("critical_route_batch_acknowledgement_version") or "critical-route-batch-v1")[:48]
                        if batch_authorized else None
                    ),
                    "status": "awaiting_discovery" if batch_authorized else "not_authorized",
                    "reason_code": "" if batch_authorized else "explicit_opt_in_not_selected",
                    "reason": (
                        "" if batch_authorized
                        else "The separate critical-route active-test consent was not selected for this scan."
                    ),
                    "allowed_http_methods": [
                        "GET", "HEAD", "OPTIONS",
                        "POST only with explicit read-only API/form contract evidence",
                    ],
                    "max_routes": 5,
                }
        resource_monitor = ScanResourceMonitor.from_options(scanner_instance, options)
        scanner_instance._resource_monitor = resource_monitor
        resource_monitor.start()

        # Clear the UI hint from an earlier preflight retry. This operation is
        # still before any target traffic, so a Redis failure here is retryable.
        connection.hdel(f"scan:{scan_id}", "retry_pending", "retry_reason")

        # From this point onward the scanner may emit target traffic. A failure
        # is terminal for this job and must never replay the scan automatically.
        scan_started = True
        scanner_instance.start()

        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            final_status = scan.status if scan else "error"
            try:
                report = json.loads(scan.results or "{}") if scan else {}
            except (json.JSONDecodeError, TypeError):
                report = {}
            if not isinstance(report, dict):
                report = {}
            stats = report.get("scan_stats", {})
            stats = stats if isinstance(stats, dict) else {}
            context = report.get("context", {})
            context = context if isinstance(context, dict) else {}
            site_summary = report.get("site_intelligence", {})
            site_summary = site_summary if isinstance(site_summary, dict) else {}
            coverage = report.get("scan_coverage", {})
            coverage = coverage if isinstance(coverage, dict) else {}
            coverage_counts = coverage.get("counts", {})
            coverage_counts = coverage_counts if isinstance(coverage_counts, dict) else {}
            pipeline = report.get("pipeline", {})
            pipeline = pipeline if isinstance(pipeline, dict) else {}
            stages = pipeline.get("stages", {})
            stages = stages if isinstance(stages, dict) else {}
            logger.info(
                "Scan terminal summary %s",
                json.dumps({
                    "scan_id": scan_id,
                    "status": str(final_status or "unknown"),
                    "requests_made": stats.get("requests_made", stats.get("total_requests", 0)),
                    "urls_discovered": len(context.get("urls_found", []) or []),
                    "forms_discovered": len(context.get("forms_found", []) or []),
                    "findings": len(report.get("vulnerabilities", []) or []),
                    "modules_scheduled": coverage_counts.get("scheduled", stats.get("modules_total", 0)),
                    "modules_completed": coverage_counts.get("completed", stats.get("modules_completed", 0)),
                    "modules_failed": coverage_counts.get("failed", stats.get("modules_failed", 0)),
                    "modules_unstarted": coverage_counts.get("unstarted", stats.get("modules_unstarted", 0)),
                    "pipeline_stages": {
                        str(name)[:48]: str(value.get("status") or "unknown")[:24]
                        for name, value in stages.items()
                        if isinstance(value, dict)
                    },
                    "site_map": {
                        "persisted": bool(site_summary.get("persisted")),
                        "partial": bool(site_summary.get("partial")),
                        "reason": str(site_summary.get("reason") or "")[:80],
                        "profile_id": site_summary.get("profile_id"),
                        "graph_nodes": (site_summary.get("graph_summary") or {}).get("node_count", 0)
                            if isinstance(site_summary.get("graph_summary"), dict) else 0,
                        "graph_edges": (site_summary.get("graph_summary") or {}).get("edge_count", 0)
                            if isinstance(site_summary.get("graph_summary"), dict) else 0,
                    },
                }, ensure_ascii=False, sort_keys=True),
            )

        if options.get("critical_route_batch_authorized") is True:
            try:
                _queue_critical_route_batch(app, scan_id, options)
            except Exception:
                # A child-route scheduling issue must never invalidate the parent report.
                logger.exception("Authorized critical-route batch scheduling failed for scan %s", scan_id)

        _update_critical_route_audit(app, scan_id, options, final_status)

        if getattr(scanner_instance, "_force_worker_exit", False):
            # The terminal report has been committed by scanner_instance.start().
            # RQ's Linux worker executes jobs in an isolated workhorse process;
            # terminate that process so Python threads which ignored cancellation
            # cannot continue issuing requests after the scan is finalized.
            logger.critical(
                "Terminating unresponsive RQ workhorse for scan %s after durable finalization.",
                scan_id,
            )
            if heartbeat_stop is not None:
                heartbeat_stop.set()
            if heartbeat_thread is not None:
                heartbeat_thread.join(timeout=2.0)
            try:
                connection.delete(payload_key(scan_id))
            except Exception:
                logger.exception("Unable to remove encrypted options before hard worker exit for %s.", scan_id)
            os._exit(70)

        return {"scan_id": scan_id, "status": final_status}

    except Exception as exc:
        if not scan_started and _is_transient_bootstrap_error(exc):
            retry_policy = _setup_retry_policy()
            if retry_policy is not None:
                preserve_encrypted_payload = True
                _mark_scan_retry_pending(app, scan_id, f"{type(exc).__name__}: {exc}", connection)
                logger.warning(
                    "Transient pre-scan dependency failure for %s; returning bounded RQ retry policy.",
                    scan_id,
                    exc_info=True,
                )
                return retry_policy

        logger.exception("Scan worker failed for %s", scan_id)
        _set_scan_error(app, scan_id, f"{type(exc).__name__}: {exc}")
        _update_critical_route_audit(app, scan_id, options, "error")
        raise

    finally:
        if heartbeat_stop is not None:
            heartbeat_stop.set()
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=2.0)
        if resource_monitor is not None:
            try:
                resource_monitor.stop()
            except Exception:
                logger.exception("Per-job resource monitor cleanup failed for scan %s", scan_id)
        if scanner_instance is not None:
            try:
                scanner_instance.shutdown_selenium_driver()
            except Exception:
                logger.exception("Selenium cleanup failed for scan %s", scan_id)

        if not preserve_encrypted_payload:
            try:
                redis_connection = connection or scanner.redis_client
                if redis_connection is not None:
                    redis_connection.delete(payload_key(scan_id))
            except Exception:
                logger.exception("Unable to remove encrypted scan payload for %s", scan_id)


def run_worker_health_check(nonce: str):
    """Minimal real-worker smoke task used by deployment checks.

    It exercises the isolated RQ process, Flask app factory, PostgreSQL session,
    and Redis client without opening any target connection or creating a scan.
    """
    import scanner
    from sqlalchemy import text
    from . import create_app

    if not isinstance(nonce, str) or not nonce or len(nonce) > 128:
        raise ValueError("Worker health nonce is invalid.")

    app = create_app()
    with app.app_context():
        result = scanner.db.session.execute(text("SELECT 1")).scalar_one()
        if result != 1:
            raise RuntimeError("PostgreSQL health query returned an unexpected result.")

    if scanner.redis_client is None:
        raise RuntimeError("Redis client is unavailable inside the RQ worker.")

    marker = f"worker:health:{nonce}"
    scanner.redis_client.setex(marker, 120, "ok")
    return {"nonce": nonce, "status": "ok", "database": "ok", "redis": "ok"}
