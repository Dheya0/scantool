"""Operational dead-letter tooling for durable scan jobs.

Roadmap (Phase 1, still required): "Add operational dead-letter retention,
alerting, and explicit review/requeue tooling for jobs that exhaust their
bounded retries."

Semantics
---------
When a durable scan job terminally fails, a bounded dead-letter record is
kept in Redis so an operator can review and act on it explicitly:

- ``record_dead_letter`` is called by the recovery/reconciliation paths.
  A scan that never started executing (row still ``queued`` and no worker
  heartbeat) keeps its encrypted options and is marked ``requeueable``:
  re-running it cannot replay target traffic because none ever happened.
  A scan that already started is recorded as ``review_only`` and its
  encrypted payload is deleted as before (replay would be unsafe).
- ``requeue_dead_letter`` is an explicit operator action (CLI). It verifies
  the entry, re-arms the scan row and Redis state, and enqueues a fresh RQ
  job reusing the still-encrypted payload.
- ``discard_dead_letter`` removes the entry (and any retained payload).

Retention is bounded by ``SCANNER_DEAD_LETTER_RETENTION_SECONDS``
(default 14 days, clamped 1-30 days) and by a capped index list.
Alerting: every record emits a structured ERROR log line, which log
aggregators can route to on-call channels.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import click

logger = logging.getLogger(__name__)

DEAD_LETTER_PREFIX = "dead_letter:"
DEAD_LETTER_INDEX = "dead_letter:index"
DEAD_LETTER_INDEX_MAX = 1000

DEFAULT_RETENTION_SECONDS = 14 * 24 * 60 * 60
MIN_RETENTION_SECONDS = 24 * 60 * 60
MAX_RETENTION_SECONDS = 30 * 24 * 60 * 60


class DeadLetterError(RuntimeError):
    """Raised when a dead-letter action cannot be completed safely."""


def retention_seconds() -> int:
    raw = os.getenv("SCANNER_DEAD_LETTER_RETENTION_SECONDS", str(DEFAULT_RETENTION_SECONDS))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = DEFAULT_RETENTION_SECONDS
    return min(max(value, MIN_RETENTION_SECONDS), MAX_RETENTION_SECONDS)


def _clamp_text(value: Any, limit: int = 300) -> str:
    return str(value or "")[:limit]


def _entry_key(scan_id: str) -> str:
    return f"{DEAD_LETTER_PREFIX}{scan_id}"


def scan_ever_started(connection, scan_id: str) -> bool:
    """True when the worker published a heartbeat (``worker_started_at_epoch``).

    The heartbeat is published before the encrypted payload is decrypted and
    before any target module can start, so its presence proves execution
    began and replay would be unsafe.
    """
    try:
        started = connection.hget(f"scan:{scan_id}", "worker_started_at_epoch")
        return bool(started)
    except Exception:
        # Cannot prove it never started; treat as started (fail-closed).
        return True


def record_dead_letter(
    connection,
    scan_id: str,
    reason_code: str,
    reason: str,
    *,
    row_status: str,
    target_url: str = "",
    owner: str = "",
    payload_preserved: bool = False,
) -> Optional[Dict[str, Any]]:
    """Persist one bounded dead-letter entry. Returns the entry or None."""
    try:
        retention = retention_seconds()
        requeueable = bool(payload_preserved) and row_status == "queued"
        now = time.time()
        entry = {
            "scan_id": str(scan_id),
            "reason_code": _clamp_text(reason_code, 80),
            "reason": _clamp_text(reason),
            "row_status_at_failure": _clamp_text(row_status, 20),
            "target_url": _clamp_text(target_url, 500),
            "owner": _clamp_text(owner, 120),
            "requeueable": "1" if requeueable else "0",
            "payload_preserved": "1" if payload_preserved else "0",
            "recorded_at_epoch": now,
            "expires_at_epoch": now + retention,
            "review_status": "pending",
        }
        pipe = connection.pipeline()
        pipe.hset(_entry_key(scan_id), mapping=entry)
        pipe.expire(_entry_key(scan_id), retention)
        pipe.lpush(DEAD_LETTER_INDEX, str(scan_id))
        pipe.ltrim(DEAD_LETTER_INDEX, 0, DEAD_LETTER_INDEX_MAX - 1)
        pipe.expire(DEAD_LETTER_INDEX, retention)
        pipe.execute()

        # Structured alert line for log aggregation / on-call routing.
        logger.error(
            "DEAD_LETTER_RECORDED scan_id=%s reason_code=%s requeueable=%s target=%s",
            scan_id, entry["reason_code"], requeueable, entry["target_url"],
        )
        return entry
    except Exception:
        logger.exception("Unable to record dead letter for scan %s", scan_id)
        return None


def _hydrate_entry(scan_id: str, mapping: Dict[str, str]) -> Dict[str, Any]:
    entry = dict(mapping)
    entry["scan_id"] = str(scan_id)
    entry["requeueable"] = entry.get("requeueable") == "1"
    entry["payload_preserved"] = entry.get("payload_preserved") == "1"
    entry["review_status"] = entry.get("review_status") or "pending"
    return entry


def list_dead_letters(connection, limit: int = 50) -> List[Dict[str, Any]]:
    """Return the most recent dead-letter entries (bounded)."""
    limit = min(max(int(limit), 1), 500)
    try:
        scan_ids = connection.lrange(DEAD_LETTER_INDEX, 0, limit - 1)
    except Exception:
        logger.exception("Unable to list dead letters.")
        return []

    entries: List[Dict[str, Any]] = []
    for raw_id in scan_ids:
        scan_id = raw_id if isinstance(raw_id, str) else raw_id.decode("utf-8", "replace")
        try:
            mapping = connection.hgetall(_entry_key(scan_id))
        except Exception:
            continue
        if not mapping:
            # Expired entry still present in the index; clean lazily.
            try:
                connection.lrem(DEAD_LETTER_INDEX, 1, raw_id)
            except Exception:
                pass
            continue
        entries.append(_hydrate_entry(scan_id, mapping))
    return entries


def get_dead_letter(connection, scan_id: str) -> Optional[Dict[str, Any]]:
    """Return one dead-letter entry, or None when unknown/expired."""
    try:
        mapping = connection.hgetall(_entry_key(scan_id))
    except Exception:
        logger.exception("Unable to read dead letter %s", scan_id)
        return None
    if not mapping:
        return None
    return _hydrate_entry(str(scan_id), mapping)


def _remove_entry(connection, scan_id: str, *, also_delete_payload: bool) -> None:
    from .queueing import payload_key

    pipe = connection.pipeline()
    pipe.delete(_entry_key(scan_id))
    pipe.lrem(DEAD_LETTER_INDEX, 1, str(scan_id))
    if also_delete_payload:
        pipe.delete(payload_key(scan_id))
    pipe.execute()


def discard_dead_letter(connection, scan_id: str) -> bool:
    """Discard a dead-letter entry and any retained encrypted payload."""
    entry = get_dead_letter(connection, scan_id)
    if entry is None:
        return False
    try:
        _remove_entry(
            connection,
            scan_id,
            also_delete_payload=entry["payload_preserved"],
        )
        logger.info("DEAD_LETTER_DISCARDED scan_id=%s", scan_id)
        return True
    except Exception as exc:
        raise DeadLetterError(f"Unable to discard dead letter {scan_id}.") from exc


def requeue_dead_letter(app, connection, scan_id: str) -> Dict[str, Any]:
    """Explicit operator requeue of a never-started scan with its sealed payload.

    Safety rules (fail closed):
    - The dead-letter entry must exist and be ``requeueable``.
    - The encrypted payload must still exist (it is never re-created here).
    - The PostgreSQL row must exist and be in ``error``.
    - Any old RQ job object for this scan id is deleted first so the job id
      can be reused; this must run inside an application context.
    """
    import scanner
    from .models import Scan
    from .queueing import payload_key, get_scan_queue, rq_status_value

    entry = get_dead_letter(connection, scan_id)
    if entry is None:
        raise DeadLetterError(f"No dead-letter entry exists for scan {scan_id}.")
    if not entry["requeueable"]:
        raise DeadLetterError(
            f"Scan {scan_id} started executing before it failed; requeue is "
            "forbidden because replaying target traffic is unsafe. Review the "
            "partial report and submit a new scan instead."
        )

    encrypted = connection.get(payload_key(scan_id))
    if not encrypted:
        raise DeadLetterError(
            f"The encrypted options for scan {scan_id} expired; requeue is no "
            "longer possible. Submit a new scan instead."
        )

    with app.app_context():
        scan = scanner.db.session.get(Scan, str(scan_id))
        if scan is None:
            raise DeadLetterError(f"Scan row {scan_id} no longer exists.")
        if scan.status != "error":
            raise DeadLetterError(
                f"Scan {scan_id} is '{scan.status}', not 'error'; refusing to requeue."
            )

        queue = get_scan_queue()
        try:
            old_job = queue.fetch_job(str(scan_id))
            if old_job is not None:
                status = rq_status_value(old_job.get_status(refresh=True))
                if status in {"queued", "started", "deferred", "scheduled"}:
                    raise DeadLetterError(
                        f"Scan {scan_id} still has an active RQ job ({status}); refusing to requeue."
                    )
                old_job.delete()
        except DeadLetterError:
            raise
        except Exception:
            logger.exception("Pre-requeue job cleanup failed for %s", scan_id)
            raise DeadLetterError(
                f"Unable to inspect the old RQ job for scan {scan_id}; refusing to requeue."
            )

        scan.status = "queued"
        try:
            results = json.loads(scan.results or "{}")
            if not isinstance(results, dict):
                results = {}
        except (json.JSONDecodeError, TypeError):
            results = {}
        stats = results.get("scan_stats")
        if not isinstance(stats, dict):
            stats = {}
        stats["status"] = "queued"
        stats["requeued_from_dead_letter"] = True
        stats["requeued_at"] = datetime.now(timezone.utc).isoformat()
        stats.pop("recovery_reason_code", None)
        stats.pop("recovery_reason", None)
        results["scan_stats"] = stats
        scan.results = json.dumps(results, ensure_ascii=False)
        scanner.db.session.commit()

        pipe = connection.pipeline()
        pipe.hset(f"scan:{scan_id}", mapping={
            "status": "queued",
            "phase": "Requeued From Dead Letter",
            "progress": 0,
            "requeued_at_epoch": time.time(),
        })
        pipe.hdel(
            f"scan:{scan_id}",
            "recovery_reason_code",
            "heartbeat_at_epoch",
            "worker_started_at_epoch",
            "heartbeat_sequence",
            "worker_pid",
            "heartbeat_interval_seconds",
        )
        pipe.rpush(
            f"scan_log:{scan_id}",
            "[OPERATOR] Requeued from the dead-letter queue with its sealed encrypted options.",
        )
        pipe.ltrim(f"scan_log:{scan_id}", -200, -1)
        pipe.execute()

        timeout = int(os.getenv("SCAN_JOB_TIMEOUT_SECONDS", "6000"))
        job = queue.enqueue_call(
            func="scanner.tasks.run_scan_job",
            args=(str(scan_id),),
            job_id=str(scan_id),
            timeout=timeout,
            result_ttl=24 * 60 * 60,
            failure_ttl=7 * 24 * 60 * 60,
            description=f"Operator requeue of dead-lettered scan {scan_id}",
        )
        connection.hset(f"scan:{scan_id}", "job_id", job.id)
        connection.expire(payload_key(scan_id), retention_seconds())

        try:
            _remove_entry(connection, str(scan_id), also_delete_payload=False)
        except Exception:
            logger.exception("Dead-letter cleanup after requeue failed for %s", scan_id)

        logger.info("DEAD_LETTER_REQUEUED scan_id=%s job_id=%s", scan_id, job.id)
        return {"scan_id": str(scan_id), "job_id": job.id, "status": "queued"}


def register_cli(app) -> None:
    """Attach the ``flask dead-letter`` operator command group."""

    @app.cli.group("dead-letter")
    def dead_letter_cli():
        """Review, requeue, or discard dead-lettered scan jobs."""

    @dead_letter_cli.command("list")
    def list_command():
        """Show the most recent dead-lettered scans."""
        import scanner

        if scanner.redis_client is None:
            raise SystemExit("Redis is unavailable; dead-letter tooling requires Redis.")
        entries = list_dead_letters(scanner.redis_client, limit=50)
        if not entries:
            click.echo("No dead-lettered scans recorded.")
            return
        for entry in entries:
            click.echo(
                f"{entry['scan_id']}  reason={entry['reason_code']}  "
                f"requeueable={entry['requeueable']}  "
                f"status={entry['row_status_at_failure']}  "
                f"target={entry['target_url']}"
            )

    @dead_letter_cli.command("inspect")
    @click.argument("scan_id")
    def inspect_command(scan_id: str):
        """Show one dead-letter entry in full."""
        import scanner

        if scanner.redis_client is None:
            raise SystemExit("Redis is unavailable; dead-letter tooling requires Redis.")
        entry = get_dead_letter(scanner.redis_client, scan_id)
        if entry is None:
            raise SystemExit(f"No dead-letter entry for {scan_id}.")
        click.echo(json.dumps(entry, ensure_ascii=False, indent=2, default=str))

    @dead_letter_cli.command("requeue")
    @click.argument("scan_id")
    def requeue_command(scan_id: str):
        """Explicitly requeue a never-started scan with its sealed payload."""
        import scanner

        if scanner.redis_client is None:
            raise SystemExit("Redis is unavailable; dead-letter tooling requires Redis.")
        result = requeue_dead_letter(app, scanner.redis_client, scan_id)
        click.echo(
            f"Requeued scan {result['scan_id']} as RQ job {result['job_id']}."
        )

    @dead_letter_cli.command("discard")
    @click.argument("scan_id")
    def discard_command(scan_id: str):
        """Discard a dead-letter entry and delete any retained encrypted payload."""
        import scanner

        if scanner.redis_client is None:
            raise SystemExit("Redis is unavailable; dead-letter tooling requires Redis.")
        if discard_dead_letter(scanner.redis_client, scan_id):
            click.echo(f"Discarded dead letter {scan_id} (retained payload deleted).")
        else:
            raise SystemExit(f"No dead-letter entry for {scan_id}.")
