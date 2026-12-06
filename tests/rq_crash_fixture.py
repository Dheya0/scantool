"""Crash fixture executed only by the RQ integration test suite.

This function commits a representative partial scan snapshot and then exits
its RQ work-horse process abruptly. It is intentionally not imported by the
production application or registered as an application route.
"""

from __future__ import annotations

import json
import os


def crash_after_persisting_partial_scan(scan_id: str) -> None:
    """Persist a partial report, then terminate the RQ child without cleanup."""
    import scanner
    from scanner.models import Scan

    app = scanner.create_app()
    with app.app_context():
        # Discard any SQLAlchemy pool inherited from the parent worker process.
        scanner.db.session.remove()
        scanner.db.engine.dispose(close=False)
        scan = scanner.db.session.get(Scan, scan_id)
        if scan is None:
            raise RuntimeError(f"Crash fixture scan {scan_id} does not exist.")

        partial = {
            "scan_id": scan_id,
            "target": scan.target_url,
            "vulnerabilities": [
                {
                    "name": "Persisted before worker crash",
                    "severity": "High",
                    "evidence": {"url": scan.target_url},
                }
            ],
            "risk_score": 7,
            "scan_stats": {
                "status": "running",
                "requests_made": 17,
                "network_operations": 17,
            },
        }
        scan.status = "running"
        scan.results = json.dumps(partial, ensure_ascii=False)
        scanner.db.session.commit()

    if scanner.redis_client is not None:
        scanner.redis_client.hset(
            f"scan:{scan_id}",
            mapping={"status": "running", "progress": 47},
        )

    # No finally block runs, just like an unhandled work-horse termination.
    os._exit(73)
