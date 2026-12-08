"""Worker-failure regression: keep evidence and redact error secrets."""

import json

import scanner
from scanner.models import Scan, User
from scanner.tasks import (
    _redact_worker_error,
    _set_scan_error,
    _update_critical_route_audit,
)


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


def test_critical_route_audit_updates_parent_with_safe_terminal_summary(monkeypatch, tmp_path):
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "critical-audit.sqlite"))
    monkeypatch.setenv("SCANNER_ROLE", "worker")

    app = scanner.create_app()
    with app.app_context():
        owner = User(
            username="critical-audit-owner",
            email="critical-audit-owner@example.test",
            password_hash="not-used",
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()
        parent = Scan(
            id="critical-audit-parent",
            target_url="https://app.example.test/",
            user_id=owner.id,
            status="completed",
            results=json.dumps({
                "critical_route_active_tests": [{
                    "scan_id": "critical-audit-child",
                    "route_asset_key": "route-asset-1",
                    "status": "queued",
                }],
            }),
        )
        child = Scan(
            id="critical-audit-child",
            target_url="https://app.example.test/admin/users",
            user_id=owner.id,
            status="completed",
            results=json.dumps({
                "vulnerabilities": [{"name": "Synthetic Finding", "evidence": {"payload": "never-copy"}}],
                "scan_stats": {
                    "status": "completed",
                    "requests_made": 17,
                    "requests_blocked": 2,
                    "duration": "14.2 seconds",
                    "module_execution_completeness": "complete",
                    "overall_coverage_completeness": "partial",
                },
            }),
        )
        scanner.db.session.add_all([parent, child])
        scanner.db.session.commit()

    updated = _update_critical_route_audit(
        app,
        "critical-audit-child",
        {
            "critical_route_parent_scan_id": "critical-audit-parent",
            "critical_route_asset_key": "route-asset-1",
        },
        "completed",
    )
    assert updated is True

    with app.app_context():
        parent = scanner.db.session.get(Scan, "critical-audit-parent")
        results = json.loads(parent.results)
        entry = results["critical_route_active_tests"][0]
        assert entry["status"] == "completed"
        assert entry["completed_at"]
        assert entry["result_summary"] == {
            "scan_status": "completed",
            "finding_count": 1,
            "requests_made": 17,
            "requests_blocked": 2,
            "duration": "14.2 seconds",
            "module_execution_completeness": "complete",
            "overall_coverage_completeness": "partial",
        }
        assert "never-copy" not in json.dumps(entry, ensure_ascii=False)

        scanner.db.session.delete(scanner.db.session.get(Scan, "critical-audit-child"))
        scanner.db.session.delete(scanner.db.session.get(Scan, "critical-audit-parent"))
        owner = scanner.db.session.query(User).filter_by(username="critical-audit-owner").one()
        scanner.db.session.delete(owner)
        scanner.db.session.commit()


def test_worker_error_redaction_masks_key_value_and_url_credentials():def test_worker_error_redaction_masks_key_value_and_url_credentials():
    safe = _redact_worker_error(
        "password=pass123 api_key:abc123 https://user:pass@example.test/"
    )
    assert "pass123" not in safe
    assert "abc123" not in safe
    assert "user:pass" not in safe
    assert "[REDACTED]" in safe



def test_worker_error_redaction_masks_bearer_basic_cookie_and_json_secrets():
    diagnostic = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.signature\n"
        "Proxy-Authorization=Basic dXNlcjpwYXNzd29yZA==\n"
        "Cookie: sessionid=private-session; csrf=private-csrf\n"
        '{"password":"json-password","client_secret":"json-client-secret"}\n'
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
