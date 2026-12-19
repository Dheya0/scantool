"""Regression tests for automatically scheduling route tests from the current scan."""

import json
import uuid

import scanner
import scanner.tasks as tasks
from scanner.models import Scan, User


def test_partial_parent_scan_schedules_child_from_its_own_graph_without_site_profile(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv(
        "DATABASE_URL",
        "sqlite:///" + str(tmp_path / "critical-route-partial-scheduler.sqlite"),
    )
    monkeypatch.setenv("SCANNER_ROLE", "worker")

    app = scanner.create_app()
    parent_id = str(uuid.uuid4())
    queued = []

    def record_enqueue(scan_id, target_url, user_id, options):
        queued.append({
            "scan_id": scan_id,
            "target_url": target_url,
            "user_id": user_id,
            "options": options,
        })

    monkeypatch.setattr(tasks, "enqueue_scan", record_enqueue)

    with app.app_context():
        owner = User(
            username=f"critical-route-owner-{parent_id[:8]}",
            email=f"critical-route-owner-{parent_id[:8]}@example.test",
            password_hash="not-used",
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()

        parent_results = {
            "scan_id": parent_id,
            "target": "https://app.example.test/",
            "vulnerabilities": [],
            "risk_score": 0,
            "scan_stats": {
                "status": "partial",
                "requests_made": 9,
                "requests_blocked": 0,
            },
            "context": {
                "urls_found": [
                    "https://app.example.test/",
                    "https://app.example.test/admin/users",
                ],
                "apis_found": [],
                "js_endpoints": [],
                "interesting_paths": [],
                "forms_found": [],
            },
        }
        parent = Scan(
            id=parent_id,
            target_url="https://app.example.test/",
            user_id=owner.id,
            status="partial",
            results=json.dumps(parent_results),
        )
        scanner.db.session.add(parent)
        scanner.db.session.commit()
        owner_id = owner.id

    # Deliberately create no SiteProfile. A partial scan may keep the old
    # trusted profile pointer, but its own current discovery graph is enough
    # to build the separately scoped route-test plan.
    batch = tasks._queue_critical_route_batch(
        app,
        parent_id,
        {
            "target_url": "https://app.example.test/",
            "authorization": True,
            "critical_route_batch_authorized": True,
            "critical_route_batch_authorized_at": "2026-12-19T08:00:00+00:00",
            "critical_route_batch_acknowledgement_version": "critical-route-batch-v1",
            "max_network_operations": 2000,
            "max_duration_seconds": 3600,
        },
    )

    assert batch["authorized"] is True
    assert batch["routes_discovered"] == 1
    assert batch["routes_eligible"] == 1
    assert batch["status"] == "queued"
    assert len(queued) == 1
    assert queued[0]["user_id"] == str(owner_id)
    assert queued[0]["target_url"] == "https://app.example.test/admin/users"
    assert queued[0]["options"]["critical_route_test"] is True
    assert queued[0]["options"]["critical_route_parent_scan_id"] == parent_id
    assert queued[0]["options"]["scope_paths"] == ["/admin/users"]
    assert "POST" in queued[0]["options"]["critical_route_allowed_methods"] or (
        queued[0]["options"]["critical_route_allowed_methods"] == ["GET"]
    )

    with app.app_context():
        parent = scanner.db.session.get(Scan, parent_id)
        persisted = json.loads(parent.results)
        batch_record = persisted["critical_route_batch"]
        entries = persisted["critical_route_active_tests"]
        assert batch_record["counts"]["routes_enqueued"] == 1
        assert batch_record["counts"]["routes_pending"] == 1
        assert entries[0]["status"] == "queued"
        assert entries[0]["scope"]["exact_path"] == "/admin/users"
        child = scanner.db.session.get(Scan, queued[0]["scan_id"])
        assert child is not None
        assert child.status == "queued"

        scanner.db.session.delete(child)
        scanner.db.session.delete(parent)
        owner = scanner.db.session.get(User, owner_id)
        if owner is not None:
            scanner.db.session.delete(owner)
        scanner.db.session.commit()
