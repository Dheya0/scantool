"""Worker-failure regression: keep evidence and redact error secrets."""

import json

import scanner
from scanner.models import Scan, User
from scanner.tasks import _redact_worker_error, _set_scan_error


def test_worker_error_preserves_partial_findings_and_redacts_secrets(monkeypatch, tmp_path):
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "worker-error.sqlite"))
    monkeypatch.setenv("SCANNER_ROLE", "worker")

    app = scanner.create_app()
    scan_id = "worker-error-preserve-0001"

    initial_results = {
        "scan_id": scan_id,
        "target": "https://authorized.example.test/",
        "vulnerabilities": [
            {
                "name": "Confirmed Test Finding",
                "severity": "High",
                "evidence": {"url": "https://authorized.example.test/path"},
            }
        ],
        "risk_score": 7,
        "scan_stats": {
            "status": "running",
            "duration": "12 seconds",
            "requests_made": 9,
        },
    }

    with app.app_context():
        owner = User(
            username="worker-error-owner",
            email="worker-error-owner@example.test",
            password_hash="not-used-in-test",
        )
        scanner.db.session.add(owner)
        scanner.db.session.commit()
        scan = Scan(
            id=scan_id,
            target_url="https://authorized.example.test/",
            user_id=owner.id,
            status="running",
            results=json.dumps(initial_results),
        )
        scanner.db.session.add(scan)
        scanner.db.session.commit()

    _set_scan_error(
        app,
        scan_id,
        "RuntimeError: password=DoNotLeakMe token=AlsoSecret https://admin:supersecret@example.test",
    )

    with app.app_context():
        persisted = scanner.db.session.get(Scan, scan_id)
        assert persisted.status == "error"
        result = json.loads(persisted.results)
        assert result["risk_score"] == 7
        assert result["vulnerabilities"][0]["name"] == "Confirmed Test Finding"
        assert result["scan_stats"]["requests_made"] == 9
        assert result["scan_stats"]["status"] == "error"
        assert "DoNotLeakMe" not in result["scan_stats"]["worker_error"]
        assert "AlsoSecret" not in result["scan_stats"]["worker_error"]
        assert "supersecret" not in result["scan_stats"]["worker_error"]

        scanner.db.session.delete(persisted)
        scanner.db.session.delete(owner)
        scanner.db.session.commit()


def test_worker_error_redaction_masks_key_value_and_url_credentials():
    safe = _redact_worker_error(
        "password=pass123 api_key:abc123 https://user:pass@example.test/"
    )
    assert "pass123" not in safe
    assert "abc123" not in safe
    assert "user:pass" not in safe
    assert "[REDACTED]" in safe



def test_worker_error_redaction_masks_bearer_basic_cookie_and_json_secrets():
    diagnostic = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.signature\\n"
        "Proxy-Authorization=Basic dXNlcjpwYXNzd29yZA==\\n"
        "Cookie: sessionid=private-session; csrf=private-csrf\\n"
        '{"password":"json-password","client_secret":"json-client-secret"}\\n'
        "https://example.test/path?access_token=query-secret&api_key=query-key"
    )

    safe = _redact_worker_error(diagnostic)

    for secret in (
        "eyJhbGciOiJIUzI1NiJ9.secret.signature",
        "dXNlcjpwYXNzd29yZA==",
        "private-session",
        "private-csrf",
        "json-password",
        "json-client-secret",
        "query-secret",
        "query-key",
    ):
        assert secret not in safe
    assert safe.count("[REDACTED]") >= 6
