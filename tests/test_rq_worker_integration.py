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

        def shutdown_selenium_driver(self):
            return None

    from . import _does_not_exist  # noqa: F401
