"""Real Redis/RQ integration tests.

These tests run in CI against a dedicated ephemeral Redis service. They do not
start a scanner worker or generate target traffic.
"""

import os
import uuid

import pytest
import redis
from cryptography.fernet import Fernet

import scanner
import scanner.queueing as queueing


@pytest.mark.skipif(
    not os.getenv("REDIS_URL"),
    reason="REDIS_URL is required for the real Redis/RQ integration test",
)
def test_rq_enqueue_encrypts_options_and_cancels_queued_job(monkeypatch):
    scan_id = str(uuid.uuid4())
    redis_url = os.environ["REDIS_URL"]
    encryption_key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", encryption_key)
    monkeypatch.setenv("SCAN_QUEUE_NAME", "scans-test")

    decoded_connection = redis.Redis.from_url(redis_url, decode_responses=True)
    monkeypatch.setattr(scanner, "redis_client", decoded_connection)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)

    options = {
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "username_value": "test-account",
        "password_value": "a-secret-that-must-not-be-plain-in-redis",
    }

    try:
        job = queueing.enqueue_scan(
            scan_id=scan_id,
            target_url=options["target_url"],
            owner="integration-test",
            options=options,
        )

        assert job.id == scan_id
        assert tuple(job.args) == (scan_id,)
        assert "a-secret-that-must-not-be-plain-in-redis" not in repr(job.args)

        raw_connection = queueing._rq_connection()
        encrypted_payload = raw_connection.get(queueing.payload_key(scan_id))
        assert encrypted_payload is not None
        assert b"a-secret-that-must-not-be-plain-in-redis" not in encrypted_payload
        assert queueing.decrypt_scan_options(encrypted_payload) == {
            **options,
            "rate_limit_tenant": "integration-test",
        }
        assert job.timeout == int(os.getenv("SCAN_JOB_TIMEOUT_SECONDS", "6000"))

        state = decoded_connection.hgetall(f"scan:{scan_id}")
        assert state["status"] == "queued"
        assert state["job_id"] == scan_id

        assert queueing.cancel_queued_scan(scan_id) is True
        assert decoded_connection.hget(f"scan:{scan_id}", "status") == "aborted"
        assert decoded_connection.get(queueing.payload_key(scan_id)) is None
    finally:
        try:
            queueing.get_scan_queue().fetch_job(scan_id).delete()
        except Exception:
            pass
        decoded_connection.delete(
            f"scan:{scan_id}",
            f"scan_log:{scan_id}",
            queueing.payload_key(scan_id),
        )
        decoded_connection.close()
        try:
            raw_connection = queueing._rq_connection()
            raw_connection.close()
        except Exception:
            pass
        monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
        monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)
