"""RQ worker entry point for durable scan execution."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def _set_scan_error(app, scan_id: str, message: str):
    import scanner
    from .models import Scan

    try:
        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            if scan:
                scan.status = "error"
                scan.results = json.dumps({
                    "scan_id": scan_id,
                    "target": scan.target_url,
                    "scan_time": datetime.now(timezone.utc).isoformat(),
                    "vulnerabilities": [],
                    "risk_score": 0,
                    "scan_stats": {
                        "status": "error",
                        "worker_error": message[:500],
                    },
                })
                scanner.db.session.commit()
    except Exception:
        logger.exception("Unable to persist worker error for scan %s", scan_id)

    try:
        if scanner.redis_client:
            scanner.redis_client.hset(f"scan:{scan_id}", mapping={
                "status": "error",
                "phase": "Worker Error",
            })
            scanner.redis_client.rpush(
                f"scan_log:{scan_id}",
                f"[WORKER ERROR] {message[:300]}"
            )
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
        scanner_instance = EthicalSecurityScannerV7(app, target_url, scan_id, options)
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
        if scanner_instance is not None:
            try:
                scanner_instance.shutdown_selenium_driver()
            except Exception:
                logger.exception("Selenium cleanup failed for scan %s", scan_id)
        try:
            connection.delete(payload_key(scan_id))
        except Exception:
            logger.exception("Unable to remove encrypted scan payload for %s", scan_id)
