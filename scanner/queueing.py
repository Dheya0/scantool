"""Durable Redis/RQ dispatch for scan jobs.

Sensitive scan options (especially authentication credentials) are encrypted with
Fernet before being placed in Redis. RQ job arguments contain only the scan ID.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict

from cryptography.fernet import Fernet, InvalidToken
import redis
from rq import Queue

import scanner


class ScanQueueError(RuntimeError):
    """Raised when a scan cannot be safely persisted and queued."""


PAYLOAD_PREFIX = "scan_payload:"
PAYLOAD_TTL_SECONDS = 7 * 24 * 60 * 60
SCAN_STATE_TTL_SECONDS = 7 * 24 * 60 * 60


def _redis():
    connection = scanner.redis_client
    if connection is None:
        raise ScanQueueError("Redis is unavailable; scan queueing is disabled.")
    return connection


def _fernet() -> Fernet:
    key = (os.getenv("SCANNER_JOB_ENCRYPTION_KEY") or "").strip()
    if not key:
        raise ScanQueueError(
            "SCANNER_JOB_ENCRYPTION_KEY is required to queue scans safely. "
            "Generate one with Fernet.generate_key() and store it in the secret manager."
        )
    try:
        return Fernet(key.encode("ascii"))
    except Exception as exc:
        raise ScanQueueError("SCANNER_JOB_ENCRYPTION_KEY is not a valid Fernet key.") from exc


def encrypt_scan_options(options: Dict[str, Any]) -> bytes:
    payload = json.dumps(options, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return _fernet().encrypt(payload)


def decrypt_scan_options(encrypted_payload: bytes | str) -> Dict[str, Any]:
    try:
        raw = encrypted_payload.encode("ascii") if isinstance(encrypted_payload, str) else encrypted_payload
        decoded = _fernet().decrypt(raw)
        value = json.loads(decoded.decode("utf-8"))
    except (InvalidToken, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise ScanQueueError("Encrypted scan options could not be authenticated or decoded.") from exc

    if not isinstance(value, dict):
        raise ScanQueueError("Encrypted scan options must contain a JSON object.")
    return value


def payload_key(scan_id: str) -> str:
    return f"{PAYLOAD_PREFIX}{scan_id}"


def rq_status_value(status) -> str:
    """Normalize RQ StrEnum/Enum/string status values for stable comparisons."""
    value = getattr(status, "value", status)
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    return str(value or "").strip().lower().rsplit(".", 1)[-1]


_RQ_CONNECTION = None
_RQ_CONNECTION_URL = None


def _rq_connection():
    """RQ needs a binary Redis connection; the web status client decodes UTF-8."""
    global _RQ_CONNECTION, _RQ_CONNECTION_URL
    redis_url = (os.getenv("REDIS_URL") or "").strip()
    if not redis_url:
        raise ScanQueueError("REDIS_URL is required for the durable scan queue.")
    if _RQ_CONNECTION is None or _RQ_CONNECTION_URL != redis_url:
        _RQ_CONNECTION = redis.Redis.from_url(redis_url, decode_responses=False)
        _RQ_CONNECTION_URL = redis_url
    try:
        _RQ_CONNECTION.ping()
    except Exception as exc:
        raise ScanQueueError("RQ Redis connection is unavailable.") from exc
    return _RQ_CONNECTION


def get_scan_queue() -> Queue:
    timeout = int(os.getenv("SCAN_JOB_TIMEOUT_SECONDS", "6000"))
    hard_duration = min(
        max(int(os.getenv("SCAN_HARD_MAX_DURATION_SECONDS", "5400")), 60),
        24 * 60 * 60 - 300,
    )
    required_timeout = hard_duration + 300
    if timeout < required_timeout or timeout > 24 * 60 * 60:
        raise ScanQueueError(
            "SCAN_JOB_TIMEOUT_SECONDS must be at least 300 seconds greater than "
            "SCAN_HARD_MAX_DURATION_SECONDS and no more than 86400 seconds."
        )
    return Queue(
        name=os.getenv("SCAN_QUEUE_NAME", "scans"),
        connection=_rq_connection(),
        default_timeout=timeout,
    )


def get_scan_job_status(scan_id: str) -> str:
    """Return the durable RQ state without treating Redis inspection errors as missing jobs."""
    try:
        job = get_scan_queue().fetch_job(str(scan_id))
        if job is None:
            return "missing"
        return rq_status_value(job.get_status(refresh=True))
    except Exception:
        return "unavailable"


def enqueue_scan(scan_id: str, target_url: str, owner: str, options: Dict[str, Any]):
    """Encrypt options, create scan state, then enqueue one durable RQ job."""
    connection = _redis()
    job_options = dict(options)
    job_options["rate_limit_tenant"] = str(owner)
    encrypted = encrypt_scan_options(job_options)
    key = payload_key(scan_id)
    queue = get_scan_queue()
    # get_scan_queue() validates the required persistence/cleanup headroom.
    timeout = int(os.getenv("SCAN_JOB_TIMEOUT_SECONDS", "6000"))

    try:
        pipe = connection.pipeline()
        pipe.set(key, encrypted, ex=PAYLOAD_TTL_SECONDS)
        pipe.hset(f"scan:{scan_id}", mapping={
            "status": "queued",
            "progress": 0,
            "phase": "Queued",
            "queued_at_epoch": time.time(),
            "started_at_epoch": 0,
            "finished_at_epoch": 0,
            "target_url": target_url,
            "owner": owner,
            "requests_made": 0,
            "requests_blocked": 0,
            "network_operations": 0,
            "max_network_operations": int(options.get("max_network_operations", 2000)),
            "max_duration_seconds": int(options.get("max_duration_seconds", 3600)),
            "network_rate_per_second": float(os.getenv("SCAN_DEFAULT_NETWORK_RATE_PER_SECOND", "5")),
            "network_rate_burst": int(os.getenv("SCAN_NETWORK_RATE_BURST", "10")),
            "rate_limit_waits": 0,
            "resource_budget_exhausted": "",
            "vulnerabilities_found": 0,
            "errors_encountered": 0,
            "modules_total": 0,
        })
        pipe.expire(f"scan:{scan_id}", SCAN_STATE_TTL_SECONDS)
        pipe.expire(f"scan_log:{scan_id}", SCAN_STATE_TTL_SECONDS)
        pipe.execute()

        job = queue.enqueue_call(
            func="scanner.tasks.run_scan_job",
            args=(scan_id,),
            job_id=scan_id,
            timeout=timeout,
            result_ttl=24 * 60 * 60,
            failure_ttl=7 * 24 * 60 * 60,
            description=f"Authorized scan {scan_id} for {target_url}",
        )
        connection.hset(f"scan:{scan_id}", "job_id", job.id)
        connection.rpush(
            f"scan_log:{scan_id}",
            "[QUEUE] Scan safely encrypted and accepted by the durable worker queue."
        )
        connection.ltrim(f"scan_log:{scan_id}", -200, -1)
        connection.expire(f"scan_log:{scan_id}", SCAN_STATE_TTL_SECONDS)
        return job
    except Exception as exc:
        try:
            connection.delete(key)
            connection.hset(f"scan:{scan_id}", mapping={
                "status": "error",
                "phase": "Queue Error",
            })
            connection.rpush(f"scan_log:{scan_id}", f"[QUEUE ERROR] {type(exc).__name__}")
        except Exception:
            pass
        raise ScanQueueError(f"Unable to enqueue scan {scan_id}.") from exc


def cancel_queued_scan(scan_id: str) -> bool:
    """Cancel a job only while it is still queued; running jobs use cooperative abort."""
    connection = _redis()
    queue = get_scan_queue()
    job = queue.fetch_job(scan_id)
    if job is None:
        return False

    try:
        status = job.get_status(refresh=True)
    except Exception:
        return False
    if status != "queued":
        return False

    job.cancel()
    connection.hset(f"scan:{scan_id}", mapping={
        "status": "aborted",
        "phase": "Cancelled Before Start",
    })
    connection.rpush(f"scan_log:{scan_id}", "[USER ACTION] Queued scan cancelled before execution.")
    connection.ltrim(f"scan_log:{scan_id}", -200, -1)
    connection.delete(payload_key(scan_id))
    return True


def reconcile_scan_state(scan) -> bool:
    """Mark a queued/running scan as error if its durable RQ job is no longer active."""
    if scan is None or scan.status not in {"queued", "running"}:
        return False

    try:
        queue = get_scan_queue()
        job = queue.fetch_job(scan.id)
        job_status = rq_status_value(job.get_status(refresh=True)) if job is not None else ""
    except Exception:
        # Never invent a worker failure when Redis or RQ cannot be inspected.
        return False

    if job_status in {"queued", "deferred", "scheduled"}:
        return False

    heartbeat_expired = False
    if job_status == "started":
        # RQ can retain a started job after a worker process dies. Reconcile it
        # only when a previously published heartbeat proves the worker is stale.
        try:
            connection = _redis()
            worker_state = connection.hgetall(f"scan:{scan.id}") or {}
            heartbeat_value = worker_state.get("heartbeat_at_epoch")
            try:
                heartbeat_epoch = float(heartbeat_value)
            except (TypeError, ValueError):
                heartbeat_epoch = 0.0

            if heartbeat_epoch <= 0:
                return False  # Legacy jobs without heartbeat telemetry remain unknown.
            try:
                interval = float(
                    worker_state.get("heartbeat_interval_seconds")
                    or os.getenv("SCAN_WORKER_HEARTBEAT_INTERVAL_SECONDS", "15")
                )
            except (TypeError, ValueError):
                interval = 15.0
            try:
                grace = float(os.getenv("SCAN_WORKER_HEARTBEAT_GRACE_SECONDS", "180"))
            except (TypeError, ValueError):
                grace = 180.0
            stale_after = min(max(grace, max(30.0, interval * 3.0)), 3600.0)
            heartbeat_expired = (time.time() - heartbeat_epoch) > stale_after
        except Exception:
            # An unreadable heartbeat is not evidence that the worker stopped.
            return False
        if not heartbeat_expired:
            return False

    if job_status == "finished":
        # RQ keeps the return value after the worker exits. A finished job is
        # not a missing job: restore its explicit terminal status and reconcile
        # it with the persisted report before falling back to a worker-crash error.
        try:
            job_result = job.return_value()
        except Exception:
            job_result = None

        reported_status = (
            str(job_result.get("status", "")).strip().lower()
            if isinstance(job_result, dict) else ""
        )
        if reported_status in {"completed", "partial", "error", "aborted"}:
            try:
                results = json.loads(scan.results or "{}")
                if not isinstance(results, dict):
                    results = {}
            except (json.JSONDecodeError, TypeError):
                results = {}

            has_persisted_report = (
                isinstance(results.get("vulnerabilities"), list)
                and isinstance(results.get("scan_stats"), dict)
            )
            if has_persisted_report:
                stats = results["scan_stats"]
                stats["status"] = reported_status
                stats["terminal_outcome"] = {
                    "completed": "completed",
                    "partial": "partial",
                    "error": "failed",
                    "aborted": "cancelled",
                }[reported_status]
                stats.pop("recovery_reason", None)
                scan.status = reported_status
                scan.results = json.dumps(results, ensure_ascii=False)
                try:
                    scanner.db.session.commit()
                except Exception:
                    scanner.db.session.rollback()
                    return False

                try:
                    connection = _redis()
                    update = {
                        "status": reported_status,
                        "phase": "Finalized",
                        "finished_at_epoch": (
                            stats.get("end_time") or __import__("time").time()
                        ),
                    }
                    if reported_status in {"completed", "partial", "error", "aborted"}:
                        update["progress"] = 100
                    connection.hset(f"scan:{scan.id}", mapping=update)
                    connection.rpush(
                        f"scan_log:{scan.id}",
                        f"[RECOVERY] Restored terminal status '{reported_status}' "
                        "from the completed RQ job and persisted report."
                    )
                    connection.ltrim(f"scan_log:{scan.id}", -200, -1)
                    connection.delete(payload_key(scan.id))
                except Exception:
                    pass
                return True

        # A finished RQ job without a trustworthy terminal result/report is
        # genuinely inconsistent; continue to the fail-closed recovery path.

    scan.status = "error"
    recovery_reason_code = (
        "worker_heartbeat_expired" if heartbeat_expired else "worker_job_missing_or_terminal"
    )
    recovery_reason = (
        "The worker heartbeat expired while the durable RQ job remained started."
        if heartbeat_expired
        else "No active RQ worker job exists for this scan."
    )
    try:
        results = json.loads(scan.results or "{}")
        if not isinstance(results, dict):
            results = {}
    except (json.JSONDecodeError, TypeError):
        results = {}

    results.setdefault("scan_id", scan.id)
    results.setdefault("target", scan.target_url)
    results.setdefault("vulnerabilities", [])
    results.setdefault("risk_score", 0)
    stats = results.get("scan_stats")
    if not isinstance(stats, dict):
        stats = {}
    try:
        from .engine_contracts import finalize_pipeline
        pipeline = finalize_pipeline(
            results,
            "failed",
            reason_code=recovery_reason_code,
            reason=recovery_reason,
        )
        # A dead worker can leave every stage pending; the scan-level failure is
        # still authoritative even when no individual stage reached "failed".
        pipeline["status"] = "failed"
    except Exception:
        # The report remains recoverable even if old/malformed pipeline metadata exists.
        pass

    stats["status"] = "error"
    stats["terminal_outcome"] = "failed"
    stats["recovery_reason_code"] = recovery_reason_code
    stats["recovery_reason"] = recovery_reason
    stats["termination"] = {
        "reason_code": recovery_reason_code,
        "reason": recovery_reason,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    results["scan_stats"] = stats
    scan.results = json.dumps(results, ensure_ascii=False)
    try:
        scanner.db.session.commit()
    except Exception:
        scanner.db.session.rollback()
        return False

    try:
        connection = _redis()
        connection.hset(f"scan:{scan.id}", mapping={
            "status": "error",
            "phase": "Worker Heartbeat Expired" if heartbeat_expired else "Worker Job Missing",
            "recovery_reason_code": recovery_reason_code,
            "finished_at_epoch": time.time(),
        })
        connection.rpush(
            f"scan_log:{scan.id}",
            f"[RECOVERY] {recovery_reason}"
        )
        connection.ltrim(f"scan_log:{scan.id}", -200, -1)
        # The worker is no longer active and no retry is scheduled; remove the
        # encrypted credentials/options rather than retaining an orphan payload.
        connection.delete(payload_key(scan.id))
    except Exception:
        pass
    return True
