"""Real Redis/RQ worker-to-database integration tests.

The suite consumes a real queued RQ job using SimpleWorker in-process. The
scanner engine is replaced by a deterministic stub so the test exercises worker
dispatch, payload decryption, Flask app creation, SQL persistence and cleanup
without sending traffic to any target.
"""

import json
import os
import uuid

import pytest
import redis
from cryptography.fernet import Fernet
from rq import Queue
from rq.worker import SimpleWorker

import scanner
import scanner.queueing as queueing
import scanner.tasks as tasks
from scanner.models import Scan, User


@pytest.mark.skipif(
    not os.getenv("REDIS_URL"),
    reason="REDIS_URL is required for the real Redis/RQ integration test",
)
def test_real_rq_worker_decrypts_options_and_persists_scan(monkeypatch, tmp_path):
    scan_id = str(uuid.uuid4())
    redis_url = os.environ["REDIS_URL"]
    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        database_url = "sqlite:///" + str(tmp_path / "worker-integration.sqlite")

    encryption_key = Fernet.generate_key().decode("ascii")
    queue_name = "scans-worker-integration"
    target_url = "https://authorized.example.test/"
    expected_options = {
        "target_url": target_url,
        "authorization": True,
        "username_value": "isolated-test-user",
        "password_value": "must-remain-encrypted",
        "modules": [],
    }

    monkeypatch.setenv("REDIS_URL", redis_url)
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", encryption_key)
    monkeypatch.setenv("SCAN_QUEUE_NAME", queue_name)
    monkeypatch.setenv("SCAN_SETUP_RETRY_MAX", "1")
    monkeypatch.setenv("SCAN_SETUP_RETRY_INTERVALS_SECONDS", "0")
    monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)

    decoded_connection = redis.Redis.from_url(redis_url, decode_responses=True)
    monkeypatch.setattr(scanner, "redis_client", decoded_connection)

    app = scanner.create_app()
    with app.app_context():
        user = User(
            username=f"rq-integration-{scan_id[:8]}",
            email=f"rq-integration-{scan_id[:8]}@example.test",
            password_hash="not-used-by-this-integration-test",
        )
        scanner.db.session.add(user)
        scanner.db.session.commit()

        scan = Scan(
            id=scan_id,
            target_url=target_url,
            user_id=user.id,
            status="queued",
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

    class StubScanner:
        def __init__(self, app, target, received_scan_id, options):
            assert target == target_url
            assert received_scan_id == scan_id
            assert options == expected_options
            self.app = app
            self.scan_id = received_scan_id

        def start(self):
            with self.app.app_context():
                record = scanner.db.session.get(Scan, scan_id)
                record.status = "completed"
                record.results = json.dumps({
                    "scan_id": scan_id,
                    "target": target_url,
                    "vulnerabilities": [],
                    "risk_score": 0,
                    "scan_stats": {"status": "completed", "test_worker": True},
                })
                scanner.db.session.commit()
            scanner.redis_client.hset(
                f"scan:{scan_id}",
                mapping={"status": "completed", "progress": 100},
            )

        def _record_job_resource_usage(self, **metrics):
            self.resource_metrics = metrics

        def _stop_for_job_resource_budget(self, **metrics):
            self.resource_limit = metrics
            return True

        @property
        def logger(self):
            import logging
            return logging.getLogger("rq-worker-integration-stub")

        def shutdown_selenium_driver(self):
            return None

    import scanner.scanner_core as core_module
    monkeypatch.setattr(core_module, "EthicalSecurityScannerV7", StubScanner)

    # Simulate a temporary Redis/bootstrap connectivity fault exactly once.
    # RQ must retry the same job, and the encrypted options must survive attempt 1.
    original_create_app = scanner.create_app
    create_app_attempts = {"count": 0}

    def transient_create_app_once():
        create_app_attempts["count"] += 1
        if create_app_attempts["count"] == 1:
            raise redis.exceptions.ConnectionError("temporary CI bootstrap outage")
        return original_create_app()

    monkeypatch.setattr(scanner, "create_app", transient_create_app_once)

    queue = Queue(name=queue_name, connection=queueing._rq_connection())
    raw_connection = queueing._rq_connection()
    decoded_connection.hset(f"scan:{scan_id}", mapping={
        "status": "queued",
        "progress": 0,
        "target_url": target_url,
    })
    decoded_connection.set(
        queueing.payload_key(scan_id),
        queueing.encrypt_scan_options(expected_options),
    )
    job = queue.enqueue_call(
        func="scanner.tasks.run_scan_job",
        args=(scan_id,),
        job_id=scan_id,
        result_ttl=600,
        failure_ttl=600,
    )

    try:
        worker = SimpleWorker([queue], connection=raw_connection)
        worker.work(burst=True, with_scheduler=True, logging_level="WARNING")

        assert create_app_attempts["count"] == 2, (
            "The real RQ job should retry exactly once after a transient pre-scan bootstrap failure."
        )

        completed_job = queue.fetch_job(scan_id)
        assert completed_job is not None
        completed_status = completed_job.get_status(refresh=True)
        status_value = getattr(completed_status, "value", str(completed_status)).lower()
        assert status_value == "finished", (
            f"RQ worker status was {status_value}; exception: {completed_job.exc_info}"
        )
        assert completed_job.return_value() == {"scan_id": scan_id, "status": "completed"}

        with app.app_context():
            persisted = scanner.db.session.get(Scan, scan_id)
            assert persisted is not None
            assert persisted.status == "completed"
            result_data = json.loads(persisted.results)
            assert result_data["scan_stats"]["test_worker"] is True

        assert decoded_connection.hget(f"scan:{scan_id}", "status") == "completed"
        assert decoded_connection.hget(f"scan:{scan_id}", "retry_pending") is None
        assert decoded_connection.get(queueing.payload_key(scan_id)) is None
    finally:
        try:
            queued_or_finished = queue.fetch_job(scan_id)
            if queued_or_finished is not None:
                queued_or_finished.delete()
        except Exception:
            pass
        try:
            with app.app_context():
                persisted = scanner.db.session.get(Scan, scan_id)
                if persisted is not None:
                    scanner.db.session.delete(persisted)
                owner = User.query.filter_by(username=f"rq-integration-{scan_id[:8]}").first()
                if owner is not None:
                    scanner.db.session.delete(owner)
                scanner.db.session.commit()
        except Exception:
            scanner.db.session.rollback()
        decoded_connection.delete(
            f"scan:{scan_id}",
            f"scan_log:{scan_id}",
            queueing.payload_key(scan_id),
        )
        decoded_connection.close()
        raw_connection.close()
        monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
        monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)


@pytest.mark.skipif(
    not os.getenv("REDIS_URL"),
    reason="REDIS_URL is required for the real Redis/RQ integration test",
)
def test_orphaned_worker_reconciliation_preserves_snapshot_and_deletes_secret(monkeypatch):
    scan_id = str(uuid.uuid4())
    target_url = "https://authorized.example.test/"
    queue_name = "scans-recovery-integration"
    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setenv("SCAN_QUEUE_NAME", queue_name)
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)

    decoded_connection = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    monkeypatch.setattr(scanner, "redis_client", decoded_connection)
    app = scanner.create_app()
    queue = queueing.get_scan_queue()
    from rq.job import JobStatus

    # Model an RQ work-horse crash/abandonment: the job is in FailedJobRegistry,
    # while the PostgreSQL row still says running and contains a partial snapshot.
    failed_job = queue.enqueue_call(
        func="scanner.tasks.run_worker_health_check",
        args=("abandoned-crash-fixture",),
        job_id=scan_id,
        result_ttl=600,
        failure_ttl=600,
    )
    failed_job.set_status(JobStatus.FAILED)
    failed_job.save()
    queue.failed_job_registry.add(failed_job, ttl=600)
    assert scan_id in queue.failed_job_registry

    snapshot = {
        "scan_id": scan_id,
        "target": target_url,
        "vulnerabilities": [{"name": "Previously confirmed finding", "severity": "High"}],
        "risk_score": 7,
        "scan_stats": {"status": "running", "requests_made": 12},
    }

    with app.app_context():
        owner = User(
            username=f"rq-recovery-{scan_id[:8]}",
            email=f"rq-recovery-{scan_id[:8]}@example.test",
            password_hash="not-used-by-this-integration-test",
        )
        scanner.db.session.add(owner)
        scanner.db.session.commit()
        scan = Scan(
            id=scan_id,
            target_url=target_url,
            user_id=owner.id,
            status="running",
            results=json.dumps(snapshot),
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

    decoded_connection.hset(f"scan:{scan_id}", mapping={"status": "running"})
    decoded_connection.set(
        queueing.payload_key(scan_id),
        queueing.encrypt_scan_options({
            "target_url": target_url,
            "authorization": True,
            "password_value": "orphan-secret",
        }),
    )

    try:
        with app.app_context():
            scan = scanner.db.session.get(Scan, scan_id)
            assert queueing.reconcile_scan_state(scan) is True

        with app.app_context():
            persisted = scanner.db.session.get(Scan, scan_id)
            assert persisted.status == "error"
            result = json.loads(persisted.results)
            assert result["vulnerabilities"][0]["name"] == "Previously confirmed finding"
            assert result["risk_score"] == 7
            assert result["scan_stats"]["requests_made"] == 12
        assert result["scan_stats"]["status"] == "error"

        assert decoded_connection.hget(f"scan:{scan_id}", "status") == "error"
        assert decoded_connection.get(queueing.payload_key(scan_id)) is None
    finally:
        try:
            failed_job = queue.fetch_job(scan_id)
            if failed_job is not None:
                queue.failed_job_registry.remove(failed_job)
                failed_job.delete()
        except Exception:
            pass
        try:
            with app.app_context():
                persisted = scanner.db.session.get(Scan, scan_id)
                if persisted is not None:
                    owner = scanner.db.session.get(User, persisted.user_id)
                    scanner.db.session.delete(persisted)
                    if owner is not None:
                        scanner.db.session.delete(owner)
                    scanner.db.session.commit()
        except Exception:
            scanner.db.session.rollback()
        decoded_connection.delete(
            f"scan:{scan_id}",
            f"scan_log:{scan_id}",
            queueing.payload_key(scan_id),
        )
        decoded_connection.close()
        monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
        monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)


@pytest.mark.skipif(
    not os.getenv("REDIS_URL") or not os.getenv("DATABASE_URL") or os.name != "posix",
    reason="Redis, PostgreSQL, and POSIX fork support are required for a real RQ work-horse crash test",
)
def test_real_rq_work_horse_crash_is_recovered_after_web_process_restart(monkeypatch):
    """Crash a forked RQ work-horse after its partial DB commit, then run startup recovery."""
    from rq import Worker

    scan_id = str(uuid.uuid4())
    redis_url = os.environ["REDIS_URL"]
    database_url = os.environ["DATABASE_URL"]
    queue_name = f"scans-real-workhorse-crash-{scan_id[:8]}"

    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("SCAN_QUEUE_NAME", queue_name)
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)

    decoded_connection = redis.Redis.from_url(redis_url, decode_responses=True)
    monkeypatch.setattr(scanner, "redis_client", decoded_connection)
    worker_app = scanner.create_app()

    with worker_app.app_context():
        owner = User(
            username=f"rq-crash-{scan_id[:8]}",
            email=f"rq-crash-{scan_id[:8]}@example.test",
            password_hash="not-used-by-this-integration-test",
        )
        scanner.db.session.add(owner)
        scanner.db.session.commit()
        scan = Scan(
            id=scan_id,
            target_url="https://authorized.example.test/",
            user_id=owner.id,
            status="queued",
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

    decoded_connection.hset(f"scan:{scan_id}", mapping={
        "status": "queued",
        "progress": 0,
        "target_url": "https://authorized.example.test/",
    })
    encrypted_options = queueing.encrypt_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "password_value": "preserve-until-recovery",
    })
    decoded_connection.set(queueing.payload_key(scan_id), encrypted_options)

    queue = queueing.get_scan_queue()
    raw_connection = queueing._rq_connection()
    job = queue.enqueue_call(
        func="tests.rq_crash_fixture.crash_after_persisting_partial_scan",
        args=(scan_id,),
        job_id=scan_id,
        result_ttl=600,
        failure_ttl=600,
        description="Integration fixture: terminate the real RQ work-horse after a partial report commit",
    )
    worker = Worker([queue], connection=raw_connection)

    try:
        # Worker (not SimpleWorker) forks a child process to execute the job.
        # The child commits a partial report then os._exit(73) bypasses all task cleanup.
        worker.work(burst=True, logging_level="WARNING")

        failed_job = queue.fetch_job(scan_id)
        assert failed_job is not None
        status_value = queueing.rq_status_value(failed_job.get_status(refresh=True))
        assert status_value == "failed", (
            f"Expected a failed RQ job after work-horse exit, got {status_value}"
        )
        assert scan_id in queue.failed_job_registry

        with worker_app.app_context():
            crashed_scan = scanner.db.session.get(Scan, scan_id)
            assert crashed_scan.status == "running"
            partial = json.loads(crashed_scan.results)
            assert partial["vulnerabilities"][0]["name"] == "Persisted before worker crash"
            assert partial["scan_stats"]["requests_made"] == 17

        # An abrupt process exit bypasses the task's finally block. The
        # encrypted options must remain available until startup reconciliation.
        assert decoded_connection.get(queueing.payload_key(scan_id)) is not None

        # Simulate the replacement Web process starting after the worker crash.
        monkeypatch.setenv("SCANNER_ROLE", "web")
        assert os.getenv("SCANNER_ROLE") == "web"
        recovery_app = scanner.create_app()
        assert scanner.redis_client is not None, "Replacement Web app must reconnect to Redis."
        recovered_job = queueing.get_scan_queue().fetch_job(scan_id)
        assert recovered_job is not None
        assert queueing.rq_status_value(recovered_job.get_status(refresh=True)) == "failed"

        # The app factory must invoke recovery during Web startup, not only
        # when a scan status endpoint is queried later.
        recovery_stats = recovery_app.extensions.get("scan_recovery")
        assert recovery_stats == {
            "status": "completed",
            "candidate_count": 1,
            "recovered": 1,
            "inspection_errors": 0,
        }, recovery_stats

        with recovery_app.app_context():
            recovered = scanner.db.session.get(Scan, scan_id)
            assert recovered.status == "error"
            report = json.loads(recovered.results)
            assert report["scan_stats"]["status"] == "error"
            assert "startup" in report["scan_stats"]["recovery_reason"].lower()
            assert report["vulnerabilities"][0]["name"] == "Persisted before worker crash"
            assert report["risk_score"] == 7
            assert report["scan_stats"]["requests_made"] == 17

        assert decoded_connection.hget(f"scan:{scan_id}", "status") == "error"
        assert decoded_connection.get(queueing.payload_key(scan_id)) is None
        assert scan_id in queue.failed_job_registry

    finally:
        try:
            worker.register_death()
        except Exception:
            pass
        try:
            queue.failed_job_registry.remove(queue.fetch_job(scan_id))
        except Exception:
            pass
        try:
            remaining_job = queue.fetch_job(scan_id)
            if remaining_job is not None:
                remaining_job.delete()
        except Exception:
            pass
        try:
            with worker_app.app_context():
                persisted = scanner.db.session.get(Scan, scan_id)
                if persisted is not None:
                    owner = scanner.db.session.get(User, persisted.user_id)
                    scanner.db.session.delete(persisted)
                    if owner is not None:
                        scanner.db.session.delete(owner)
                    scanner.db.session.commit()
        except Exception:
            try:
                with worker_app.app_context():
                    scanner.db.session.rollback()
            except Exception:
                pass
        decoded_connection.delete(
            f"scan:{scan_id}",
            f"scan_log:{scan_id}",
            queueing.payload_key(scan_id),
        )
        decoded_connection.close()
        raw_connection.close()
        monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
        monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)


@pytest.mark.skipif(
    not os.getenv("REDIS_URL") or not os.getenv("DATABASE_URL"),
    reason="Redis and PostgreSQL services are required for startup recovery fail-closed testing",
)
def test_web_startup_preserves_running_scan_when_rq_status_cannot_be_read(monkeypatch):
    """An unreadable RQ status is unknown, not proof that a worker job is missing."""
    scan_id = str(uuid.uuid4())
    queue_name = f"scans-recovery-unreadable-{scan_id[:8]}"

    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setenv("SCAN_QUEUE_NAME", queue_name)
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))

    decoded_connection = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    monkeypatch.setattr(scanner, "redis_client", decoded_connection)
    app = scanner.create_app()

    with app.app_context():
        owner = User(
            username=f"rq-unreadable-{scan_id[:8]}",
            email=f"rq-unreadable-{scan_id[:8]}@example.test",
            password_hash="not-used-by-this-integration-test",
        )
        scanner.db.session.add(owner)
        scanner.db.session.commit()
        scan = Scan(
            id=scan_id,
            target_url="https://authorized.example.test/",
            user_id=owner.id,
            status="running",
            results=json.dumps({
                "scan_id": scan_id,
                "target": "https://authorized.example.test/",
                "vulnerabilities": [{"name": "Keep this partial finding", "severity": "Medium"}],
                "risk_score": 4,
                "scan_stats": {"status": "running", "requests_made": 5},
            }),
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

    decoded_connection.hset(f"scan:{scan_id}", mapping={"status": "running"})
    encrypted = queueing.encrypt_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "password_value": "must-not-be-deleted-on-unknown-job-status",
    })
    decoded_connection.set(queueing.payload_key(scan_id), encrypted)

    class UnreadableJob:
        def get_status(self, refresh=True):
            raise redis.exceptions.ConnectionError("temporary RQ status read failure")

    class QueueWithUnreadableJob:
        def fetch_job(self, requested_id):
            assert requested_id == scan_id
            return UnreadableJob()

    monkeypatch.setattr(queueing, "get_scan_queue", lambda: QueueWithUnreadableJob())
    monkeypatch.setenv("SCANNER_ROLE", "web")

    try:
        recovered = scanner._recover_orphaned_scans(app)
        assert recovered == 0
        assert app.extensions["scan_recovery"] == {
            "status": "partial",
            "candidate_count": 1,
            "recovered": 0,
            "inspection_errors": 1,
        }

        with app.app_context():
            persisted = scanner.db.session.get(Scan, scan_id)
            assert persisted.status == "running"
            report = json.loads(persisted.results)
            assert report["scan_stats"]["status"] == "running"
            assert report["vulnerabilities"][0]["name"] == "Keep this partial finding"
            assert report["risk_score"] == 4

        assert decoded_connection.hget(f"scan:{scan_id}", "status") == "running"
        assert decoded_connection.get(queueing.payload_key(scan_id)) is not None

    finally:
        try:
            with app.app_context():
                persisted = scanner.db.session.get(Scan, scan_id)
                if persisted is not None:
                    owner = scanner.db.session.get(User, persisted.user_id)
                    scanner.db.session.delete(persisted)
                    if owner is not None:
                        scanner.db.session.delete(owner)
                    scanner.db.session.commit()
        except Exception:
            with app.app_context():
                scanner.db.session.rollback()
        decoded_connection.delete(
            f"scan:{scan_id}",
            f"scan_log:{scan_id}",
            queueing.payload_key(scan_id),
        )
        decoded_connection.close()
