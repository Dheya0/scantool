"""Queue payload encryption and Redis transport contract tests."""

from cryptography.fernet import Fernet

import scanner.queueing as queueing


def test_scan_options_are_encrypted_before_redis_storage(monkeypatch):
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", key)

    options = {
        "target_url": "https://example.test/",
        "username_value": "customer-admin",
        "password_value": "do-not-store-in-cleartext",
    }
    encrypted = queueing.encrypt_scan_options(options)

    assert b"do-not-store-in-cleartext" not in encrypted
    assert b"customer-admin" not in encrypted
    assert queueing.decrypt_scan_options(encrypted) == options


def test_scan_options_reject_wrong_encryption_key(monkeypatch):
    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    encrypted = queueing.encrypt_scan_options({"password": "secret"})

    monkeypatch.setenv("SCANNER_JOB_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    try:
        queueing.decrypt_scan_options(encrypted)
    except queueing.ScanQueueError:
        pass
    else:
        raise AssertionError("Encrypted payload must fail closed with the wrong key")


def test_rq_uses_binary_redis_connection(monkeypatch):
    calls = {}

    class FakeConnection:
        def ping(self):
            return True

    fake = FakeConnection()

    def fake_from_url(url, **kwargs):
        calls["url"] = url
        calls["kwargs"] = kwargs
        return fake

    monkeypatch.setenv("REDIS_URL", "redis://:password@127.0.0.1:6379/0")
    monkeypatch.setattr(queueing.redis.Redis, "from_url", fake_from_url)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION", None)
    monkeypatch.setattr(queueing, "_RQ_CONNECTION_URL", None)

    connection = queueing._rq_connection()

    assert connection is fake
    assert calls["kwargs"].get("decode_responses") is False


def test_rq_job_timeout_must_exceed_scan_duration_with_cleanup_headroom(monkeypatch):
    monkeypatch.setenv("SCAN_HARD_MAX_DURATION_SECONDS", "5400")
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "5500")
    monkeypatch.setattr(queueing, "_rq_connection", lambda: object())

    try:
        queueing.get_scan_queue()
    except queueing.ScanQueueError as exc:
        assert "300 seconds greater" in str(exc)
    else:
        raise AssertionError("RQ timeout must exceed the maximum scan duration by 300 seconds")


def test_rq_job_timeout_accepts_exact_cleanup_headroom(monkeypatch):
    captured = {}
    monkeypatch.setenv("SCAN_HARD_MAX_DURATION_SECONDS", "5400")
    monkeypatch.setenv("SCAN_JOB_TIMEOUT_SECONDS", "5700")
    monkeypatch.setattr(queueing, "_rq_connection", lambda: object())

    class FakeQueue:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(queueing, "Queue", FakeQueue)
    queueing.get_scan_queue()

    assert captured["default_timeout"] == 5700

def test_finished_rq_job_restores_completed_scan_from_persisted_report(monkeypatch, tmp_path):
    import json
    import uuid

    import scanner
    from scanner.models import Scan, User

    scan_id = str(uuid.uuid4())
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "finished-job.sqlite"))
    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setattr(scanner, "redis_client", None)

    app = scanner.create_app()
    report = {
        "scan_id": scan_id,
        "target": "https://authorized.example.test/",
        "vulnerabilities": [{"name": "Persisted finding", "severity": "Medium"}],
        "risk_score": 4,
        "scan_stats": {
            "status": "completed",
            "requests_made": 19,
            "start_time": 1000,
            "end_time": 1034,
        },
    }

    with app.app_context():
        owner = User(
            username=f"finished-job-{scan_id[:8]}",
            email=f"finished-job-{scan_id[:8]}@example.test",
            password_hash="not-used",
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()
        scan = Scan(
            id=scan_id,
            target_url="https://authorized.example.test/",
            user_id=owner.id,
            status="queued",
            results=json.dumps(report),
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

        class FinishedJob:
            def get_status(self, refresh=True):
                return "finished"

            def return_value(self):
                return {"scan_id": scan_id, "status": "completed"}

        class FinishedQueue:
            def fetch_job(self, requested_id):
                assert requested_id == scan_id
                return FinishedJob()

        monkeypatch.setattr(queueing, "get_scan_queue", lambda: FinishedQueue())

        assert queueing.reconcile_scan_state(scan) is True
        assert scan.status == "completed"
        saved = json.loads(scan.results)
        assert saved["scan_stats"]["status"] == "completed"
        assert saved["vulnerabilities"][0]["name"] == "Persisted finding"

        scanner.db.session.delete(scan)
        scanner.db.session.delete(owner)
        scanner.db.session.commit()


def test_finished_rq_job_without_a_persisted_report_fails_closed(monkeypatch, tmp_path):
    import json
    import uuid

    import scanner
    from scanner.models import Scan, User

    scan_id = str(uuid.uuid4())
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "finished-no-report.sqlite"))
    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setattr(scanner, "redis_client", None)

    app = scanner.create_app()
    with app.app_context():
        owner = User(
            username=f"finished-no-report-{scan_id[:8]}",
            email=f"finished-no-report-{scan_id[:8]}@example.test",
            password_hash="not-used",
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()
        scan = Scan(
            id=scan_id,
            target_url="https://authorized.example.test/",
            user_id=owner.id,
            status="queued",
            results=json.dumps({"scan_id": scan_id, "vulnerabilities": []}),
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

        class FinishedJob:
            def get_status(self, refresh=True):
                return "finished"

            def return_value(self):
                return {"scan_id": scan_id, "status": "completed"}

        class FinishedQueue:
            def fetch_job(self, requested_id):
                return FinishedJob()

        monkeypatch.setattr(queueing, "get_scan_queue", lambda: FinishedQueue())

        assert queueing.reconcile_scan_state(scan) is True
        assert scan.status == "error"
        saved = json.loads(scan.results)
        assert saved["scan_stats"]["status"] == "error"
        assert "recovery_reason" in saved["scan_stats"]

        scanner.db.session.delete(scan)
        scanner.db.session.delete(owner)
        scanner.db.session.commit()


def test_rq_status_inspection_reports_worker_pickup(monkeypatch):
    class StartedJob:
        def get_status(self, refresh=True):
            assert refresh is True
            return "started"

    class StartedQueue:
        def fetch_job(self, scan_id):
            assert scan_id == "scan-123"
            return StartedJob()

    monkeypatch.setattr(queueing, "get_scan_queue", lambda: StartedQueue())
    assert queueing.get_scan_job_status("scan-123") == "started"


def test_rq_status_inspection_distinguishes_missing_from_unavailable(monkeypatch):
    class EmptyQueue:
        def fetch_job(self, _scan_id):
            return None

    monkeypatch.setattr(queueing, "get_scan_queue", lambda: EmptyQueue())
    assert queueing.get_scan_job_status("missing-scan") == "missing"

    def unavailable():
        raise queueing.ScanQueueError("Redis unavailable")

    monkeypatch.setattr(queueing, "get_scan_queue", unavailable)
    assert queueing.get_scan_job_status("unknown-scan") == "unavailable"
