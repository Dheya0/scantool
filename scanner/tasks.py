"""RQ worker entry point for durable scan execution."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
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
            parent = scanner.db.session.get(Scan, parent_scan_id)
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
