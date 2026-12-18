"""End-to-end consented critical-route test through the web route and separate RQ worker.

Runs only against the disposable loopback fixture created by ci.yml.
No external target is contacted.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

# Running a file under scripts/ places that directory at sys.path[0].
# Add the repository root explicitly so source-tree execution can import scanner.
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

os.environ.setdefault("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
os.environ.setdefault("SCANNER_ROLE", "worker")

import scanner
from scanner.models import Scan, SiteProfile, User


def main() -> None:
    app = scanner.create_app()
    origin = "http://127.0.0.1:8765"
    route_url = origin + "/admin/users"
    route_key = "ci-critical-route-" + uuid.uuid4().hex[:12]
    source_scan_id = str(uuid.uuid4())

    graph = {
        "completeness": {"complete": True, "limits": {}, "omitted": {}},
        "nodes": [
            {"type": "site", "key": "ci-site", "locator": origin, "label": origin, "attributes": {}},
            {
                "type": "host",
                "key": "ci-host",
                "locator": "127.0.0.1",
                "label": "127.0.0.1",
                "attributes": {"in_scope": True},
            },
            {
                "type": "api_endpoint",
                "key": route_key,
                "locator": route_url,
                "label": "/admin/users",
                "attributes": {
                    "route_risk": "critical",
                    "route_risk_categories": ["identity_and_access", "sensitive_data"],
                    "route_risk_signals": ["admin", "users"],
                    "query_parameter_names": ["search"],
                    "active_test_policy": "manual_approval_and_non_destructive_profile",
                },
            },
        ],
        "edges": [],
        "summary": {"node_count": 3, "edge_count": 0},
    }

    with app.app_context():
        owner = User(
            username="ci-critical-" + uuid.uuid4().hex[:12],
            email="ci-critical-" + uuid.uuid4().hex[:12] + "@example.test",
            password_hash="ci-only-unused-password-hash",
            is_email_confirmed=True,
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()
        source_scan = Scan(
            id=source_scan_id,
            target_url=origin + "/",
            user_id=owner.id,
            status="completed",
            results=json.dumps({
                "scan_id": source_scan_id,
                "target": origin + "/",
                "scan_stats": {"status": "completed"},
                "vulnerabilities": [],
            }),
        )
        scanner.db.session.add(source_scan)
        scanner.db.session.flush()
        profile = SiteProfile(
            owner_id=owner.id,
            profile_key=uuid.uuid4().hex + uuid.uuid4().hex,
            canonical_origin=origin,
            scope_fingerprint="a" * 64,
            graph_fingerprint="b" * 64,
            graph_json=json.dumps(graph),
            scan_count=1,
            last_scan_id=source_scan_id,
            last_scan_status="completed",
        )
        scanner.db.session.add(profile)
        scanner.db.session.commit()
        owner_id = owner.id
        profile_id = profile.id

    client = app.test_client()
    with client.session_transaction() as state:
        state["_user_id"] = str(owner_id)
        state["_fresh"] = True

    page = client.get(f"/site-map/{profile_id}")
    if page.status_code != 200:
        raise RuntimeError(f"Could not open test site map: HTTP {page.status_code}")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.get_data(as_text=True))
    if not match:
        raise RuntimeError("The site-map page did not render its CSRF token.")

    response = client.post(
        f"/site-map/{profile_id}/active-test",
        data={
            "csrf_token": match.group(1),
            "route_key": route_key,
            "target_url": route_url + "?search=ESSCAN_TEST",
            "authorization_confirmed": "yes",
            "risk_acknowledged": "yes",
            "typed_confirmation": "AUTHORIZE ACTIVE TEST",
        },
        follow_redirects=False,
    )
    location = response.headers.get("Location", "")
    if response.status_code != 302 or "/scan_progress/" not in location:
        raise RuntimeError(
            "The consented critical-route request was not queued: "
            f"HTTP {response.status_code}, {response.get_data(as_text=True)[:500]}"
        )

    child_id = location.rstrip("/").split("/")[-1]
    terminal = {"completed", "partial", "error", "aborted"}
    deadline = time.monotonic() + 240
    final_status = "unknown"
    audit_status = "missing"

    while time.monotonic() < deadline:
        with app.app_context():
            scanner.db.session.expire_all()
            child = scanner.db.session.get(Scan, child_id)
            parent = scanner.db.session.get(Scan, source_scan_id)
            if child is None or parent is None:
                raise RuntimeError("The child or parent scan disappeared during worker execution.")
            final_status = str(child.status or "").lower()
            try:
                parent_results = json.loads(parent.results or "{}")
            except (TypeError, ValueError):
                parent_results = {}
            entries = parent_results.get("critical_route_active_tests", [])
            entry = next(
                (
                    item for item in entries
                    if isinstance(item, dict) and item.get("scan_id") == child_id
                ),
                None,
            )
            audit_status = str(entry.get("status") or "missing") if entry else "missing"

        if final_status in terminal and audit_status in terminal:
            break
        time.sleep(1)

    if final_status not in terminal:
        raise TimeoutError(f"Critical-route child scan did not finish; last status={final_status}.")
    if final_status in {"error", "aborted"}:
        raise RuntimeError(f"Critical-route worker ended unexpectedly: {final_status}.")
    if audit_status != final_status:
        raise RuntimeError(
            f"Parent audit mismatch: child={final_status}, parent audit={audit_status}."
        )

    print({
        "critical_route_status": final_status,
        "parent_audit_status": audit_status,
        "child_scan_id": child_id,
        "scope_host": "127.0.0.1",
        "scope_path": "/admin/users",
        "synthetic_query_value_only": True,
    })


if __name__ == "__main__":
    main()
