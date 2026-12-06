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
