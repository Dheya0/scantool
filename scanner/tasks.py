"""RQ worker entry point for durable scan execution."""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def _redact_worker_error(message: str) -> str:
    """Remove common secret-bearing values before an error enters reports or logs."""
    value = str(message or "")[:1000]
    value = re.sub(
        r"(?i)(password|passwd|token|secret|authorization|api[_-]?key)(\s*[=:]\s*)([^&\s,;]+)",
        r"\1\2[REDACTED]",
        value,
    )
    value = re.sub(r"(://)[^/@\s]+:[^/@\s]+@", r"\1[REDACTED]@", value)
    return value[:500]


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
                stats["worker_error"] = safe_message
                results["scan_stats"] = stats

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
    """Load encrypted options and execute exactly one durable scan job."""
    os.environ.setdefault("SCANNER_ROLE", "worker")

    import scanner
    from . import create_app
    from .models import Scan
    from .queueing import decrypt_scan_options, payload_key

    app = create_app()
    connection = scanner.redis_client
    scanner_instance = None
    resource_monitor = None

    if connection is None:
        _set_scan_error(app, scan_id, "Redis unavailable inside scan worker.")
        raise RuntimeError("Redis unavailable inside scan worker.")

    try:
        state = connection.hgetall(f"scan:{scan_id}") or {}
        if state.get("status") == "aborted":
            with app.app_context():
                scan = scanner.db.session.get(Scan, scan_id)
                if scan:
                    scan.status = "aborted"
                    scan.results = json.dumps({
                        "scan_id": scan_id,
                        "target": scan.target_url,
                        "scan_time": datetime.now(timezone.utc).isoformat(),
                        "vulnerabilities": [],
                        "risk_score": 0,
                        "scan_stats": {"status": "aborted", "reason": "Cancelled before worker start"},
                    })
                    scanner.db.session.commit()
            return {"scan_id": scan_id, "status": "aborted"}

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
        scanner_instance.start()

        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            final_status = scan.status if scan else "error"

        return {"scan_id": scan_id, "status": final_status}
    except Exception as exc:
        logger.exception("Scan worker failed for %s", scan_id)
        _set_scan_error(app, scan_id, f"{type(exc).__name__}: {exc}")
        raise
    finally:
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
        try:
            connection.delete(payload_key(scan_id))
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
