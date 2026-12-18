"""Release-gate regression tests for OAuth, AI Recon consent and critical-route dispatch."""

from __future__ import annotations

import json
import re
import uuid
from types import SimpleNamespace

def _make_app(tmp_path, monkeypatch):
    import scanner

    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "release-gates.sqlite"))
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("SCANNER_ROLE", "worker")
    monkeypatch.setenv("AUTO_CREATE_TABLES", "0")
    monkeypatch.setenv("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.setenv("FLASK_SECRET_KEY", "release-gate-test-secret-that-is-long-enough")
    monkeypatch.delenv("FLASK_ENV", raising=False)

    app = scanner.create_app()
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
    with app.app_context():
        scanner.db.create_all()
    return app


def _create_user(app, *, two_factor=False, email=None):
    import scanner
    from scanner.models import User

    user = User(
        username="release-" + uuid.uuid4().hex[:12],
        email=email or ("release-" + uuid.uuid4().hex[:12] + "@example.test"),
        password_hash="not-used-in-this-test",
        is_email_confirmed=True,
        is_2fa_enabled=two_factor,
        otp_secret="JBSWY3DPEHPK3PXP" if two_factor else None,
    )
    with app.app_context():
        scanner.db.session.add(user)
        scanner.db.session.commit()
        return user.id


def _login(client, user_id):
    with client.session_transaction() as state:
        state["_user_id"] = str(user_id)
        state["_fresh"] = True


def _csrf_header(client):
    response = client.get("/")
    assert response.status_code == 200
    match = re.search(
        r'<meta\\s+name="csrf-token"\\s+content="([^"]+)"',
        response.get_data(as_text=True),
    )
    assert match, "Dashboard must expose the application CSRF token."
    return {"X-CSRFToken": match.group(1)}


class _JsonResponse:
    def __init__(self, value):
        self._value = value

    def json(self):
        return self._value


def test_google_oauth_rejects_unverified_email_before_account_matching(tmp_path, monkeypatch):
    import scanner.main_routes as routes
    from scanner import db
    from scanner.models import User

    app = _make_app(tmp_path, monkeypatch)
    user_id = _create_user(app, email="victim@example.test")
    calls = []
    monkeypatch.setattr(routes, "login_user", lambda user, **kwargs: calls.append(user.id))

    class Google:
        def authorize_access_token(self):
            return {"id_token": "test-id-token"}

        def parse_id_token(self, token):
            assert token == "test-id-token"
            return {
                "email": "victim@example.test",
                "email_verified": False,
                "name": "Victim",
            }

    app.extensions["authlib.integrations.flask_client"] = SimpleNamespace(google=Google())
    response = app.test_client().get("/login/google/callback")
    assert response.status_code == 302
    assert calls == []
    with app.app_context():
        assert db.session.get(User, user_id) is not None


def test_github_oauth_uses_only_verified_email_and_prefers_verified_primary(tmp_path, monkeypatch):
    import scanner.main_routes as routes

    app = _make_app(tmp_path, monkeypatch)
    user_id = _create_user(app, email="verified@example.test")
    calls = []
    monkeypatch.setattr(routes, "login_user", lambda user, **kwargs: calls.append(user.id))

    class GitHub:
        def authorize_access_token(self):
            return {"access_token": "test-token"}

        def get(self, path):
            if path == "user":
                return _JsonResponse({"name": "Verified User", "login": "verified-user"})
            return _JsonResponse([
                {"email": "unverified-primary@example.test", "primary": True, "verified": False},
                {"email": "verified@example.test", "primary": False, "verified": True},
            ])

    app.extensions["authlib.integrations.flask_client"] = SimpleNamespace(github=GitHub())
    response = app.test_client().get("/login/github/callback")
    assert response.status_code == 302
    assert calls == [user_id]


def test_github_oauth_rejects_when_every_provider_email_is_unverified(tmp_path, monkeypatch):
    import scanner.main_routes as routes

    app = _make_app(tmp_path, monkeypatch)
    _create_user(app, email="victim@example.test")
    calls = []
    monkeypatch.setattr(routes, "login_user", lambda user, **kwargs: calls.append(user.id))

    class GitHub:
        def authorize_access_token(self):
            return {"access_token": "test-token"}

        def get(self, path):
            if path == "user":
                return _JsonResponse({"name": "Victim", "login": "victim"})
            return _JsonResponse([
                {"email": "victim@example.test", "primary": True, "verified": False}
            ])

    app.extensions["authlib.integrations.flask_client"] = SimpleNamespace(github=GitHub())
    response = app.test_client().get("/login/github/callback")
    assert response.status_code == 302
    assert calls == []


def test_oauth_preserves_local_totp_before_creating_authenticated_session(tmp_path, monkeypatch):
    import scanner.main_routes as routes
    from scanner.models import User

    app = _make_app(tmp_path, monkeypatch)
    user_id = _create_user(app, two_factor=True, email="totp-user@example.test")
    login_calls = []
    monkeypatch.setattr(routes, "login_user", lambda user, **kwargs: login_calls.append(user.id))

    class Google:
        def authorize_access_token(self):
            return {"id_token": "test-id-token"}

        def parse_id_token(self, token):
            return {
                "email": "totp-user@example.test",
                "email_verified": True,
                "name": "TOTP User",
            }

    app.extensions["authlib.integrations.flask_client"] = SimpleNamespace(google=Google())
    client = app.test_client()
    response = client.get("/login/google/callback")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/verify-2fa")
    assert login_calls == []
    with client.session_transaction() as state:
        assert str(state["user_id_for_2fa"]) == str(user_id)
        assert "_user_id" not in state
    with app.app_context():
        user = User.query.filter_by(email="totp-user@example.test").one()
        assert user.is_2fa_enabled is True


def test_ai_recon_requires_authorization_before_constructing_scanner(tmp_path, monkeypatch):
    import scanner.main_routes as routes

    app = _make_app(tmp_path, monkeypatch)
    user_id = _create_user(app)
    client = app.test_client()
    _login(client, user_id)
    constructed = []
    monkeypatch.setattr(
        routes,
        "EthicalSecurityScannerV7",
        lambda *args, **kwargs: constructed.append((args, kwargs)),
    )

    response = client.post(
        "/ai-recon",
        json={
            "target_url": "https://app.example.test/",
            "authorization_confirmed": False,
        },
        headers=_csrf_header(client),
    )
    assert response.status_code == 400
    assert constructed == []


def test_ai_recon_passes_verified_consent_and_bounded_options_to_scanner(tmp_path, monkeypatch):
    import scanner.main_routes as routes

    app = _make_app(tmp_path, monkeypatch)
    user_id = _create_user(app)
    client = app.test_client()
    _login(client, user_id)
    constructed = []
    shutdown = []

    class FakeScanner:
        def __init__(self, app_instance, target_url, scan_id, options):
            constructed.append((target_url, options))
            self.context = object()

        def shutdown_selenium_driver(self):
            shutdown.append(True)

    class FakeRecon:
        def __init__(self, context):
            assert context is not None

        def run(self):
            return {"module_status": "completed", "analysis": {"page_type": "fixture"}}

    monkeypatch.setattr(routes, "EthicalSecurityScannerV7", FakeScanner)
    monkeypatch.setattr(routes, "AIReconModule", FakeRecon)

    response = client.post(
        "/ai-recon",
        json={
            "target_url": "https://app.example.test/",
            "authorization_confirmed": True,
        },
        headers=_csrf_header(client),
    )
    assert response.status_code == 200
    assert response.get_json()["module_status"] == "completed"
    assert constructed[0][1]["authorization"] is True
    assert constructed[0][1]["max_network_operations"] == 30
    assert constructed[0][1]["max_duration_seconds"] == 60
    assert shutdown == [True]


def _seed_critical_route_profile(app):
    import scanner
    from scanner.models import Scan, SiteProfile, User

    origin = "https://app.example.test"
    route_locator = origin + "/admin/users"
    graph = {
        "completeness": {"complete": True, "limits": {}, "omitted": {}},
        "nodes": [
            {"type": "site", "key": "site-node", "locator": origin, "label": origin, "attributes": {}},
            {"type": "host", "key": "host-node", "locator": "app.example.test", "label": "app.example.test", "attributes": {}},
            {
                "type": "api_endpoint",
                "key": "critical-route-key",
                "locator": route_locator,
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
            username="critical-" + uuid.uuid4().hex[:10],
            email="critical-" + uuid.uuid4().hex[:10] + "@example.test",
            password_hash="not-used-in-this-test",
            is_email_confirmed=True,
        )
        scanner.db.session.add(owner)
        scanner.db.session.flush()
        source_scan = Scan(
            id=str(uuid.uuid4()),
            target_url=origin + "/",
            user_id=owner.id,
            status="completed",
            results=json.dumps({
                "scan_time": "2026-12-18T00:00:00+00:00",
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
            last_scan_id=source_scan.id,
            last_scan_status="completed",
        )
        scanner.db.session.add(profile)
        scanner.db.session.commit()
        return owner.id, profile.id, source_scan.id


def _critical_route_form(csrf_token, *, target_url=None, risk_acknowledged="yes"):
    return {
        "csrf_token": csrf_token,
        "route_key": "critical-route-key",
        "target_url": target_url or "https://app.example.test/admin/users?search=ESSCAN_TEST",
        "authorization_confirmed": "yes",
        "risk_acknowledged": risk_acknowledged,
        "typed_confirmation": "AUTHORIZE ACTIVE TEST",
    }


def test_critical_route_requires_csrf_before_any_enqueue(tmp_path, monkeypatch):
    import scanner.main_routes as routes

    app = _make_app(tmp_path, monkeypatch)
    owner_id, profile_id, _source_scan_id = _seed_critical_route_profile(app)
    client = app.test_client()
    _login(client, owner_id)
    calls = []
    monkeypatch.setattr(routes, "enqueue_scan", lambda *args, **kwargs: calls.append(args))

    response = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(""),
    )
    assert response.status_code == 400
    assert calls == []


def test_critical_route_validates_consent_scope_enqueue_and_worker_audit(tmp_path, monkeypatch):
    import scanner
    import scanner.main_routes as routes
    from scanner.models import Scan
    from scanner.tasks import _update_critical_route_audit

    app = _make_app(tmp_path, monkeypatch)
    owner_id, profile_id, source_scan_id = _seed_critical_route_profile(app)
    client = app.test_client()
    _login(client, owner_id)
    enqueued = []

    def fake_enqueue(scan_id, target_url, owner, options):
        enqueued.append({
            "scan_id": scan_id,
            "target_url": target_url,
            "owner": owner,
            "options": options,
        })

    monkeypatch.setattr(routes, "enqueue_scan", fake_enqueue)
    page = client.get(f"/site-map/{profile_id}")
    assert page.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.get_data(as_text=True))
    assert match, "Site map must render the CSRF token for active-test approval."
    csrf_token = match.group(1)

    invalid = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(
            csrf_token,
            target_url="https://app.example.test/admin/roles?search=ESSCAN_TEST",
        ),
    )
    assert invalid.status_code == 302
    assert enqueued == []

    incomplete = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(csrf_token, risk_acknowledged="no"),
    )
    assert incomplete.status_code == 302
    assert enqueued == []

    response = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(csrf_token),
    )
    assert response.status_code == 302
    assert len(enqueued) == 1
    item = enqueued[0]
    options = item["options"]
    assert options["critical_route_test"] is True
    assert options["critical_route_parent_scan_id"] == source_scan_id
    assert options["critical_route_asset_key"] == "critical-route-key"
    assert options["scope_paths"] == ["/admin/users"]
    assert options["scope_hosts_exact"] is True
    assert options["critical_route_inputs"] == []

    child_id = item["scan_id"]
    with app.app_context():
        child = scanner.db.session.get(Scan, child_id)
        assert child is not None and child.status == "queued"
        parent = scanner.db.session.get(Scan, source_scan_id)
        parent_results = json.loads(parent.results)
        audit_entries = parent_results["critical_route_active_tests"]
        assert len(audit_entries) == 1
        assert audit_entries[0]["scan_id"] == child_id
        assert audit_entries[0]["acknowledgements"] == {
            "permission_confirmed": True,
            "risk_acknowledged": True,
            "typed_confirmation": "AUTHORIZE ACTIVE TEST",
        }
        assert audit_entries[0]["scope"]["exact_path"] == "/admin/users"

    duplicate = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(csrf_token),
    )
    assert duplicate.status_code == 302
    assert len(enqueued) == 1

    with app.app_context():
        child = scanner.db.session.get(Scan, child_id)
        child.status = "completed"
        child_results = json.loads(child.results)
        child_results["scan_stats"] = {"status": "completed", "requests_made": 2}
        child.results = json.dumps(child_results)
        scanner.db.session.commit()

    assert _update_critical_route_audit(app, child_id, options, "completed") is True
    with app.app_context():
        parent = scanner.db.session.get(Scan, source_scan_id)
        final_results = json.loads(parent.results)
        final_entry = final_results["critical_route_active_tests"][0]
        assert final_entry["status"] == "completed"
        assert final_entry["completed_at"]
        assert final_entry["result_summary"]["requests_made"] == 2


def test_critical_route_queue_failure_is_recorded_without_target_requests(tmp_path, monkeypatch):
    import scanner
    import scanner.main_routes as routes
    from scanner.models import Scan

    app = _make_app(tmp_path, monkeypatch)
    owner_id, profile_id, source_scan_id = _seed_critical_route_profile(app)
    client = app.test_client()
    _login(client, owner_id)

    page = client.get(f"/site-map/{profile_id}")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.get_data(as_text=True))
    assert match
    csrf_token = match.group(1)

    def fail_enqueue(*args, **kwargs):
        raise routes.ScanQueueError("fixture queue failure")

    monkeypatch.setattr(routes, "enqueue_scan", fail_enqueue)
    response = client.post(
        f"/site-map/{profile_id}/active-test",
        data=_critical_route_form(csrf_token),
    )
    assert response.status_code == 302

    with app.app_context():
        parent = scanner.db.session.get(Scan, source_scan_id)
        parent_results = json.loads(parent.results)
        entry = parent_results["critical_route_active_tests"][0]
        child = scanner.db.session.get(Scan, entry["scan_id"])
        assert child.status == "error"
        assert entry["status"] == "queue_failed"
        assert entry["completed_at"]
