"""Tests for persistent site graph sanitization, tenant isolation, and scan learning."""

import json
import logging
from flask import Flask

import scanner.site_intelligence as site_intelligence
from scanner import db
from scanner.models import Scan, SiteAsset, SiteProfile, SiteRelation, SiteTestMemory, User
from scanner.site_intelligence import (
    build_application_graph,
    get_site_profile_for_owner,
    load_site_baseline,
    persist_site_intelligence,
    sanitise_url,
    site_profile_identity,
)


def _scan_context():
    return {
        "urls_found": {
            "https://app.example.test/",
            "https://app.example.test/accounts/12345678?view=summary&access_token=top-secret",
            "https://outside.example.org/private",
        },
        "apis_found": {"https://app.example.test/api/execute?session_id=private"},
        "js_endpoints": {"https://app.example.test/api/graphql"},
        "interesting_paths": {"/reports/9f8e7d6c5b4a3210"},
        "technologies": {"FrameworkX": "4.2"},
        "technology_inventory": {
            "technologies": {"GraphQL": {"category": "api", "confidence": 0.92}}
        },
        "browser_network_observations": [{
            "url": "https://app.example.test/api/execute",
            "protocol": "graphql",
            "graphql_operation_present": True,
            "resource_type": "Fetch",
            "method": "POST",
            "request_content_type": "application/json",
            "response_status": 200,
            "response_mime_type": "application/json",
        }],
        "forms_found": [{
            "url": "https://app.example.test/account/update?csrf=private",
            "method": "post",
            "source": "browser_network",
            "inputs": [
                {"name": "display_name", "type": "string", "in": "body"},
                {"name": "password", "type": "string", "in": "body"},
            ],
        }],
        "surface_routing_plan": {"detected_protocols": ["rest", "graphql", "websocket"]},
        "business_logic_workflow_inventory": [{
            "workflow_name": "Account Settings",
            "endpoint_steps": [{"path": "/api/account"}],
            "business_invariants_detected": ["object_ownership"],
            "contains_state_changing_steps": True,
        }],
    }


def test_url_sanitization_removes_query_values_fragments_and_credentials():
    safe = sanitise_url(
        "https://app.example.test/orders/123456789?view=full&access_token=secret#private",
        "https://app.example.test/",
        {"app.example.test"},
    )
    assert safe["locator"] == "https://app.example.test/orders/{id}"
    assert safe["query_parameter_names"] == ["view"]
    assert "secret" not in repr(safe)
    assert "private" not in repr(safe)

    assert sanitise_url(
        "https://user:password@app.example.test/private",
        "https://app.example.test/",
        {"app.example.test"},
    ) is None
    assert sanitise_url(
        "https://outside.example.org/private",
        "https://app.example.test/",
        {"app.example.test"},
    ) is None


def test_profile_identity_is_stable_but_tenant_and_scope_isolated():
    first = site_profile_identity(10, "https://app.example.test/", {"scope_domains": "api.example.test"})
    same = site_profile_identity(10, "https://APP.example.test:443/path", {"scope_domains": "api.example.test"})
    another_user = site_profile_identity(11, "https://app.example.test/", {"scope_domains": "api.example.test"})
    broader_scope = site_profile_identity(10, "https://app.example.test/", {
        "scope_domains": "api.example.test,cdn.example.test"
    })

    assert first["profile_key"] == same["profile_key"]
    assert first["profile_key"] != another_user["profile_key"]
    assert first["profile_key"] != broader_scope["profile_key"]


def test_profile_identity_normalizes_comma_and_whitespace_separated_port_scopes():
    list_scope = site_profile_identity(
        12, "https://app.example.test/", {"scope_ports": [8443, 9443]}
    )
    string_scope = site_profile_identity(
        12, "https://app.example.test/", {"scope_ports": "8443 9443"}
    )
    mixed_scope = site_profile_identity(
        12, "https://app.example.test/", {"scope_ports": "8443, 9443"}
    )

    assert list_scope["profile_key"] == string_scope["profile_key"]
    assert list_scope["profile_key"] == mixed_scope["profile_key"]


def test_graph_builder_maps_routes_protocols_workflows_and_findings_without_secrets():
    graph = build_application_graph(
        "https://app.example.test/",
        {"scope_domains": ""},
        {
            "context": _scan_context(),
            "vulnerabilities": [{
                "name": "Object Authorization Candidate",
                "severity": "Info",
                "cwe": "CWE-639",
                "confidence": 0.35,
                "evidence": {
                    "url": "https://app.example.test/accounts/12345678?access_token=private",
                    "payload_sent": "DO-NOT-STORE",
                    "response_snippet": "private response content",
                },
            }],
        },
    )

    types = {node["type"] for node in graph["nodes"]}
    assert {"site", "host", "route", "api_endpoint", "form", "technology", "protocol", "workflow", "finding"} <= types
    assert {"REST", "GRAPHQL", "WEBSOCKET"} <= set(graph["summary"]["protocols"])
    serialized = json.dumps(graph, ensure_ascii=False)
    for secret in (
        "top-secret", "private", "DO-NOT-STORE", "private response content",
        "password", "session_id", "access_token",
    ):
        assert secret not in serialized
    assert all(
        "outside.example.org" not in node["locator"]
        for node in graph["nodes"]
    )
    assert graph["summary"]["node_count"] == len(graph["nodes"])
    assert graph["summary"]["edge_count"] == len(graph["edges"])


def _database_app(tmp_path):
    app = Flask("site-intelligence-tests")
    app.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///" + str(tmp_path / "site-intelligence.sqlite"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        TESTING=True,
    )
    db.init_app(app)
    return app


def test_persistence_learns_site_graph_and_finds_deltas_without_deleting_unseen_assets(tmp_path):
    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-memory-owner",
            email="site-memory-owner@example.test",
            password_hash="test-only",
            is_email_confirmed=True,
        )
        db.session.add(user)
        db.session.flush()

        first_scan = Scan(
            id="site-intel-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(first_scan)
        db.session.commit()

        first_results = {
            "context": {
                **_scan_context(),
                "adaptive_task_execution_ledger": [{
                    "task_id": "task-memory-1",
                    "family": "api_input_contract_review",
                    "target_asset_key": "asset-memory-1",
                    "target_locator": "https://app.example.test/catalog",
                    "target_fingerprint": "f" * 64,
                    "evidence_fingerprint": "e" * 64,
                    "result_state": "assessed_no_anomaly",
                    "priority_score": 82,
                    "matched_points": 2,
                    "selected_points": 2,
                    "tested_points": 2,
                    "requests_sent": 9,
                    "point_fingerprints": ["a" * 64, "b" * 64],
                    "raw_parameter": "must-not-persist",
                    "payload": "must-not-persist",
                }],
            },
            "scan_coverage": {"module_states": {
                "SQLInjectionModuleV5": "completed",
                "AdaptiveBehaviorModule": "completed",
            }},
            "scan_stats": {"status": "completed"},
            "vulnerabilities": [{
                "name": "Object Authorization Candidate",
                "severity": "Info",
                "cwe": "CWE-639",
                "confidence": 0.35,
                "source_module": "AccessControlModule",
                "source_modules": ["AccessControlModule", "SQLInjectionModuleV5"],
                "evidence": {"url": "https://app.example.test/accounts/12345678"},
            }],
        }
        first = persist_site_intelligence(
            first_scan.id, first_scan.target_url, {}, first_results
        )
        assert first["persisted"] is True
        assert first["scan_count"] == 1
        assert first["learning"]["raw_payloads_persisted"] is False

        baseline = load_site_baseline(user.id, first_scan.target_url, {})
        assert baseline["exists"] is True
        assert baseline["scan_count"] == 1
        assert "SQLInjectionModuleV5" not in baseline["due_modules"]
        assert baseline["module_memories"]["SQLInjectionModuleV5"]["result_state"] == "completed"
        assert baseline["module_memories"]["SQLInjectionModuleV5"]["next_review_at"] is not None
        assert baseline["known_finding_count"] == 1
        prior_finding = baseline["finding_memories"][0]
        assert prior_finding["source_modules"] == [
            "AccessControlModule", "SQLInjectionModuleV5"
        ]
        task_memory = baseline["adaptive_task_memories"]["task-memory-1"]
        assert task_memory["result_state"] == "assessed_no_anomaly"
        assert task_memory["target_fingerprint"] == "f" * 64
        assert task_memory["due"] is False
        stored_memory = db.session.query(SiteTestMemory).filter_by(
            profile_id=baseline["profile_id"], memory_type="adaptive_task"
        ).one()
        assert "must-not-persist" not in stored_memory.metadata_json
        assert "payload" not in stored_memory.metadata_json

        second_scan = Scan(
            id="site-intel-scan-2",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
            results=json.dumps({"context": {"adaptive_task_execution_ledger": [{
                "task_id": "task-memory-1",
                "family": "api_input_contract_review",
                "target_asset_key": "asset-memory-1",
                "target_locator": "https://app.example.test/catalog",
                "target_fingerprint": "f" * 64,
                "evidence_fingerprint": "e" * 64,
                "result_state": "assessed_no_anomaly",
                "priority_score": 82,
                "matched_points": 2,
                "selected_points": 2,
                "tested_points": 2,
                "requests_sent": 9,
                "point_fingerprints": ["a" * 64, "b" * 64],
            }]}}),
        )
        db.session.add(second_scan)
        db.session.commit()

        changed_context = _scan_context()
        changed_context["urls_found"].add("https://app.example.test/new-area")
        no_match_ledger = [{
            "task_id": "task-memory-1",
            "family": "api_input_contract_review",
            "target_asset_key": "asset-memory-1",
            "target_locator": "https://app.example.test/catalog",
            "target_fingerprint": "f" * 64,
            "evidence_fingerprint": "0" * 64,
            "result_state": "no_matching_input",
            "priority_score": 82,
            "matched_points": 0,
            "selected_points": 0,
            "tested_points": 0,
            "requests_sent": 0,
            "point_fingerprints": [],
        }]
        changed_context["adaptive_task_execution_ledger"] = no_match_ledger
        second_scan.results = json.dumps({"context": {
            "adaptive_task_execution_ledger": no_match_ledger,
        }})
        db.session.commit()
        second_results = {
            "context": changed_context,
            "scan_coverage": {"module_states": {
                "SQLInjectionModuleV5": "completed",
                "AdaptiveBehaviorModule": "partial",
            }},
            "scan_stats": {"status": "completed"},
            "vulnerabilities": [],
        }
        second = persist_site_intelligence(
            second_scan.id, second_scan.target_url, {}, second_results
        )

        assert second["persisted"] is True
        assert second["scan_count"] == 2
        assert second["delta"]["new_assets"] >= 1
        assert second["delta"]["removed_assets_inferred"] == 0
        after_unmatched_scan = load_site_baseline(user.id, second_scan.target_url, {})
        assert after_unmatched_scan["adaptive_task_memories"]["task-memory-1"]["result_state"] == "assessed_no_anomaly"
        assert after_unmatched_scan["adaptive_task_memories"]["task-memory-1"]["due"] is False
        profile = db.session.query(SiteProfile).filter_by(owner_id=user.id).one()
        assert db.session.query(SiteAsset).filter_by(profile_id=profile.id).count() >= 1
        assert db.session.query(SiteRelation).filter_by(profile_id=profile.id).count() >= 1
        assert db.session.query(SiteTestMemory).filter_by(profile_id=profile.id).count() >= 2
        owned = get_site_profile_for_owner(user.id, profile.id)
        denied = get_site_profile_for_owner(user.id + 999, profile.id)
        assert owned is not None
        assert denied is None
        assert owned["adaptive_task_execution_ledger"][0]["task_id"] == "task-memory-1"
        assert owned["adaptive_task_execution_ledger"][0]["result_state"] == "no_matching_input"
        assert owned["adaptive_task_execution_ledger"][0]["tested_points"] == 0
        assert "must-not-persist" not in repr(owned["adaptive_task_execution_ledger"])
        historical = [
            node for node in owned["graph"]["nodes"]
            if node.get("type") == "finding"
        ]
        assert len(historical) == 1
        assert historical[0]["attributes"]["historical"] is True
        assert historical[0]["attributes"]["revalidation_state"] == "not_retested"
        assert owned["memory_summary"]["historical_findings_not_retested"] == 1


def test_graph_limit_reports_incomplete_node_and_edge_truncation(monkeypatch):
    monkeypatch.setattr(site_intelligence, "_MAX_NODES", 2)
    node_limited = build_application_graph(
        "https://app.example.test/", {}, {"context": _scan_context(), "vulnerabilities": []}
    )
    assert len(node_limited["nodes"]) <= 2
    assert node_limited["completeness"]["complete"] is False
    assert node_limited["completeness"]["omitted"]["nodes_omitted"] > 0

    monkeypatch.setattr(site_intelligence, "_MAX_NODES", 1800)
    monkeypatch.setattr(site_intelligence, "_MAX_EDGES", 0)
    edge_limited = build_application_graph(
        "https://app.example.test/", {}, {"context": _scan_context(), "vulnerabilities": []}
    )
    assert edge_limited["edges"] == []
    assert edge_limited["completeness"]["complete"] is False
    assert edge_limited["completeness"]["omitted"]["edges_omitted"] > 0


def test_incomplete_graph_does_not_replace_last_complete_profile(tmp_path, monkeypatch):
    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-incomplete-owner",
            email="site-incomplete-owner@example.test",
            password_hash="test-only",
        )
        db.session.add(user)
        db.session.flush()

        first_scan = Scan(
            id="site-incomplete-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(first_scan)
        db.session.commit()
        full_results = {
            "context": _scan_context(),
            "scan_coverage": {"module_states": {"UniversalCrawlerModule": "completed"}},
            "scan_stats": {"status": "completed"},
            "vulnerabilities": [],
        }
        stored = persist_site_intelligence(
            first_scan.id, first_scan.target_url, {}, full_results
        )
        assert stored["persisted"] is True
        profile = db.session.query(SiteProfile).filter_by(owner_id=user.id).one()
        original_fingerprint = profile.graph_fingerprint
        original_graph = profile.graph_json
        original_count = profile.scan_count

        second_scan = Scan(
            id="site-incomplete-scan-2",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(second_scan)
        db.session.commit()
        monkeypatch.setattr(site_intelligence, "_MAX_NODES", 1)
        incomplete = persist_site_intelligence(
            second_scan.id, second_scan.target_url, {}, full_results
        )

        db.session.refresh(profile)
        assert incomplete["persisted"] is False
        assert incomplete["reason"] == "graph_incomplete"
        assert incomplete["graph_completeness"]["complete"] is False
        assert profile.graph_fingerprint == original_fingerprint
        assert profile.graph_json == original_graph
        assert profile.scan_count == original_count



def test_partial_scan_persists_partial_map_without_learning_module_memory(tmp_path, monkeypatch):
    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-partial-owner",
            email="site-partial-owner@example.test",
            password_hash="test-only",
        )
        db.session.add(user)
        db.session.flush()
        scan = Scan(
            id="site-partial-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="partial",
        )
        db.session.add(scan)
        db.session.commit()

        monkeypatch.setattr(site_intelligence, "_MAX_NODES", 5)
        results = {
            "context": _scan_context(),
            "scan_coverage": {"module_states": {
                "UniversalCrawlerModule": "completed",
                "SQLInjectionModuleV5": "partial",
            }},
            "scan_stats": {"status": "partial"},
            "vulnerabilities": [],
        }
        persisted = persist_site_intelligence(
            scan.id, scan.target_url, {}, results
        )

        assert persisted["persisted"] is True
        assert persisted["partial"] is True
        assert persisted["reason"] == "partial_graph_saved"
        profile = db.session.query(SiteProfile).filter_by(owner_id=user.id).one()
        graph = json.loads(profile.graph_json)
        assert graph["assessment_status"] == "partial"
        assert graph["completeness"]["complete"] is False
        assert len(graph["nodes"]) >= 2
        assert len(graph["edges"]) >= 1
        assert db.session.query(SiteAsset).filter_by(profile_id=profile.id).count() >= 2
        assert db.session.query(SiteRelation).filter_by(profile_id=profile.id).count() >= 1
        assert db.session.query(SiteTestMemory).filter_by(profile_id=profile.id).count() == 0
        assert profile.last_scan_status == "partial"


def test_critical_routes_are_kept_in_inventory_with_safe_test_policy():

    context = {
        "urls_found": {
            "https://app.example.test/admin/users",
            "https://app.example.test/api/payments/transfer?account=123456789&token=do-not-store",
        },
        "apis_found": set(),
        "js_endpoints": set(),
        "interesting_paths": set(),
        "forms_found": [{
            "url": "https://app.example.test/api/admin/roles",
            "method": "POST",
            "inputs": [{"name": "role_name", "type": "string", "in": "body"}],
        }],
        "browser_network_observations": [{
            "url": "https://app.example.test/account/password/reset",
            "method": "POST",
            "protocol": "http_api",
            "resource_type": "Fetch",
            "response_status": 200,
        }],
    }
    graph = build_application_graph(
        "https://app.example.test/", {},
        {"context": context, "vulnerabilities": []},
    )

    risk_nodes = [
        node for node in graph["nodes"]
        if node.get("attributes", {}).get("route_risk") in {"critical", "high"}
    ]
    assert risk_nodes
    assert graph["summary"]["critical_routes"] >= 3
    assert any(
        node["attributes"]["active_test_policy"] == "manual_approval_and_non_destructive_profile"
        for node in risk_nodes
    )
    assert any(
        node["attributes"]["route_risk"] == "critical"
        and "financial_and_payment" in node["attributes"]["route_risk_categories"]
        for node in risk_nodes
    )
    assert any(
        node["type"] == "api_endpoint"
        and "identity_and_access" in node["attributes"].get("route_risk_categories", [])
        for node in risk_nodes
    )
    assert "do-not-store" not in json.dumps(graph, ensure_ascii=False)
    assert "123456789" not in json.dumps(graph, ensure_ascii=False)


def test_structural_fingerprint_is_independent_of_finding_history():
    context = _scan_context()
    first = build_application_graph(
        "https://app.example.test/", {}, {"context": context, "vulnerabilities": []}
    )
    second = build_application_graph(
        "https://app.example.test/",
        {},
        {
            "context": context,
            "vulnerabilities": [{
                "name": "Different historical finding",
                "severity": "High",
                "cwe": "CWE-79",
                "confidence": 0.9,
                "evidence": {"url": "https://app.example.test/"},
            }],
        },
    )

    assert first["fingerprint"] == second["fingerprint"]
    assert first["full_fingerprint"] != second["full_fingerprint"]


def test_cached_module_outcome_does_not_refresh_test_memory_or_extend_cache(tmp_path):
    from datetime import datetime, timedelta, timezone

    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-cache-owner",
            email="site-cache-owner@example.test",
            password_hash="test-only",
        )
        db.session.add(user)
        db.session.flush()
        scan = Scan(
            id="site-cache-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(scan)
        db.session.commit()

        base_results = {
            "context": _scan_context(),
            "scan_coverage": {"module_states": {"SQLInjectionModuleV5": "completed"}},
            "scan_stats": {"status": "completed"},
            "vulnerabilities": [],
        }
        persist_site_intelligence(scan.id, scan.target_url, {}, base_results)
        memory = db.session.query(SiteTestMemory).filter_by(
            module_name="SQLInjectionModuleV5"
        ).one()
        original_last_scan = memory.last_scan_id
        original_review = memory.next_review_at
        original_count = memory.observation_count

        second_scan = Scan(
            id="site-cache-scan-2",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(second_scan)
        db.session.commit()
        cached_results = {
            "context": _scan_context(),
            "scan_coverage": {"module_states": {"SQLInjectionModuleV5": "cached"}},
            "scan_stats": {"status": "completed"},
            "vulnerabilities": [],
        }
        persist_site_intelligence(
            second_scan.id, second_scan.target_url, {}, cached_results
        )

        db.session.refresh(memory)
        assert memory.last_scan_id == original_last_scan
        assert memory.next_review_at == original_review
        assert memory.observation_count == original_count


def test_graph_creates_separate_scoped_subdomain_and_route_prefix_nodes():
    graph = build_application_graph(
        "https://app.example.test/",
        {"scope_domains": "api.example.test"},
        {
            "context": {
                "urls_found": {
                    "https://api.example.test/v1/accounts/12345678",
                    "https://outside.example.net/not-in-scope",
                },
                "forms_found": [],
                "browser_network_observations": [],
                "technologies": {},
                "surface_routing_plan": {},
            },
            "vulnerabilities": [],
        },
    )

    hosts = {node["label"] for node in graph["nodes"] if node["type"] == "host"}
    route_groups = {node["label"] for node in graph["nodes"] if node["type"] == "route_group"}
    assert "api.example.test" in hosts
    assert "/v1" in route_groups
    assert "/v1/accounts" in route_groups
    assert not any("outside.example.net" in node["locator"] for node in graph["nodes"])


def test_failed_scan_does_not_replace_a_completed_site_profile(tmp_path):
    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-failure-owner",
            email="site-failure-owner@example.test",
            password_hash="test-only",
        )
        db.session.add(user)
        db.session.flush()
        first_scan = Scan(
            id="site-failure-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
        )
        db.session.add(first_scan)
        db.session.commit()
        completed = persist_site_intelligence(
            first_scan.id,
            first_scan.target_url,
            {},
            {
                "context": _scan_context(),
                "scan_coverage": {"module_states": {"SQLInjectionModuleV5": "completed"}},
                "scan_stats": {"status": "completed"},
                "vulnerabilities": [],
            },
        )
        assert completed["persisted"] is True
        stored_fingerprint = db.session.query(SiteProfile).filter_by(owner_id=user.id).one().graph_fingerprint

        failed_scan = Scan(
            id="site-failure-scan-2",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="error",
        )
        db.session.add(failed_scan)
        db.session.commit()
        failed = persist_site_intelligence(
            failed_scan.id,
            failed_scan.target_url,
            {},
            {
                "context": {},
                "scan_stats": {"status": "error"},
                "vulnerabilities": [],
            },
        )

        profile = db.session.query(SiteProfile).filter_by(owner_id=user.id).one()
        assert failed["persisted"] is False
        assert failed["reason"] == "scan_not_completed"
        assert profile.scan_count == 1
        assert profile.graph_fingerprint == stored_fingerprint


def test_graph_maps_authorized_ports_websockets_contracts_and_identity_metadata():
    context = _scan_context()
    context["technologies"]["open_ports"] = [22, 443]
    context["browser_network_observations"].append({
        "url": "wss://app.example.test/live/socket",
        "protocol": "websocket",
        "resource_type": "WebSocket",
        "method": "WEBSOCKET",
        "request_content_type": "",
        "response_status": 101,
        "response_mime_type": "",
    })
    context["modern_attack_surface_inventory"] = {
        "identity_metadata": [{
            "issuer": "https://login.identity.example.org/tenant-a",
            "authorization_endpoint_present": True,
            "jwks_uri_present": True,
        }],
        "api_documentation": [{
            "url": "https://app.example.test/openapi.json?access_token=private",
            "kind": "openapi_or_swagger",
            "content_type": "application/json",
        }],
        "source_maps": [{
            "url": "https://app.example.test/static/app.js.map",
            "embedded_source_count": 12,
        }],
    }

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )

    by_type = {}
    for node in graph["nodes"]:
        by_type.setdefault(node["type"], []).append(node)
    assert {node["label"] for node in by_type["network_port"]} == {"TCP 22", "TCP 443"}
    assert by_type["websocket_endpoint"][0]["locator"].startswith("wss://")
    assert by_type["identity_provider"][0]["attributes"]["in_scope"] is False
    assert by_type["api_contract"][0]["attributes"]["contract_kind"] == "openapi_or_swagger"
    assert by_type["static_asset"][0]["attributes"]["embedded_source_count"] == 12
    serialized = json.dumps(graph, ensure_ascii=False)
    assert "access_token" not in serialized
    assert "private" not in serialized


def test_graph_maps_graphql_types_and_fields_from_sanitized_schema_inventory():
    context = _scan_context()
    context["graphql_schema_inventory"] = [{
        "url": "https://app.example.test/api/execute?auth_token=private",
        "root_types": {
            "queryType": "Query",
            "mutationType": "Mutation",
        },
        "types": [
            {
                "name": "Query",
                "kind": "OBJECT",
                "fields": ["getAccount", "searchAccounts"],
            },
            {
                "name": "Account",
                "kind": "OBJECT",
                "fields": ["id", "displayName"],
            },
        ],
    }]

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )
    types = [node for node in graph["nodes"] if node["type"] == "api_type"]
    fields = [node for node in graph["nodes"] if node["type"] == "api_field"]

    assert {node["label"] for node in types} == {"Query", "Account"}
    assert {node["label"] for node in fields} == {
        "getAccount", "searchAccounts", "id", "displayName"
    }
    assert graph["summary"]["api_types"] == 2
    assert graph["summary"]["api_fields"] == 4
    serialized = json.dumps(graph, ensure_ascii=False)
    assert "private" not in serialized
    assert "auth_token" not in serialized


def test_graph_maps_json_rpc_xml_rpc_and_grpc_metadata_without_message_values():
    context = _scan_context()
    context["protocol_message_inventory"] = {
        "observation_count": 3,
        "observations": [
            {
                "protocol": "json-rpc",
                "endpoint_path": "/rpc/12345678",
                "direction": "request",
                "http_method": "POST",
                "http_status": 200,
                "messages": [{
                    "message_kind": "request",
                    "method": "orders.lookup",
                    "parameter_names": ["orderId", "profile.displayName", "access_token"],
                }],
            },
            {
                "protocol": "grpc-web",
                "endpoint_path": "/grpc-web/Inventory/Get",
                "direction": "response",
                "http_method": "POST",
                "http_status": 200,
                "transport": "grpc_web_binary",
                "frame_count": 2,
                "data_frame_count": 1,
                "trailer_field_names": ["grpc-status", "content-type"],
                "message_kind": "success_response",
                "parameter_types": ["string", "int"],
            },
            {
                "protocol": "grpc",
                "endpoint_path": "/testing.Catalog/Get",
                "direction": "response",
                "http_method": "POST",
                "http_status": 200,
                "transport": "grpc_http2",
                "frame_count": 1,
                "data_frame_count": 1,
                "descriptor_method_path": "/testing.Catalog/Get",
                "schema_resolved": True,
                "messages": [{
                    "method": "/testing.Catalog/Get",
                    "message_kind": "protobuf_message",
                    "direction": "response",
                    "parameter_names": ["result_name", "profile.display_name"],
                    "parameter_types": ["string"],
                }],
                "message_values_persisted": False,
            },
        ],
        "raw_messages_persisted": False,
        "message_values_persisted": False,
    }

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )
    endpoints = [node for node in graph["nodes"] if node["type"] == "rpc_endpoint"]
    methods = [node for node in graph["nodes"] if node["type"] == "rpc_method"]
    fields = [node for node in graph["nodes"] if node["type"] == "rpc_field"]
    types = [node for node in graph["nodes"] if node["type"] == "rpc_type"]

    assert {node["attributes"]["protocol"] for node in endpoints} == {"json-rpc", "grpc-web", "grpc"}
    assert "orders.lookup" in {node["label"] for node in methods}
    assert "/testing.Catalog/Get" in {node["label"] for node in methods}
    assert "orderId" in {node["label"] for node in fields}
    assert "profile.displayName" in {node["label"] for node in fields}
    assert {node["label"] for node in types} == {"string", "int"}
    assert "access_token" not in json.dumps(graph, ensure_ascii=False)
    assert graph["summary"]["rpc_endpoints"] == 3
    assert graph["summary"]["rpc_methods"] == 3


def test_graph_does_not_persist_non_default_ports_outside_declared_scope():
    context = {
        "urls_found": {
            "https://app.example.test:8443/authorized-api",
            "https://app.example.test:9443/unauthorized-api",
        },
        "forms_found": [],
        "browser_network_observations": [],
        "technologies": {},
        "surface_routing_plan": {},
    }
    graph = build_application_graph(
        "https://app.example.test/",
        {"scope_ports": [8443]},
        {"context": context, "vulnerabilities": []},
    )

    locators = {node["locator"] for node in graph["nodes"]}
    assert "https://app.example.test:8443/authorized-api" in locators
    assert "https://app.example.test:9443/unauthorized-api" not in locators


def test_site_profile_identity_changes_when_authorized_port_scope_changes():
    http_only = site_profile_identity(3, "https://app.example.test/", {"scope_ports": []})
    expanded = site_profile_identity(3, "https://app.example.test/", {"scope_ports": [8443]})

    assert http_only["profile_key"] != expanded["profile_key"]



def test_graph_correlates_passive_browser_flows_with_pages_and_endpoints():
    context = {
        "urls_found": set(),
        "forms_found": [],
        "browser_network_observations": [],
        "technologies": {},
        "surface_routing_plan": {},
        "browser_workflow_graph": {
            "flows": [{
                "id": "ephemeral-flow-id",
                "browser_session_id": "PRIVATE-SESSION-123",
                "frame_id": "PRIVATE-FRAME-123",
                "source_page": "/cart",
                "steps": [
                    {
                        "sequence_index": 1,
                        "method": "GET",
                        "endpoint": "/api/cart",
                        "status": 200,
                        "status_class": "2xx",
                        "resource_type": "Fetch",
                        "protocol": "http_api",
                        "initiator_type": "script",
                        "failed": False,
                        "state_changing": False,
                    },
                    {
                        "sequence_index": 2,
                        "method": "POST",
                        "endpoint": "/api/cart/items",
                        "status": 201,
                        "status_class": "2xx",
                        "resource_type": "Fetch",
                        "protocol": "http_api",
                        "initiator_type": "script",
                        "failed": False,
                        "state_changing": True,
                    },
                ],
            }],
            "endpoints": [{
                "key": "GET /api/cart",
                "methods": ["GET"],
                "statuses": [200],
                "source_pages": ["/cart"],
                "observations": 2,
                "state_changing": False,
                "failed_observations": 0,
            }],
            "browser_sessions": [{
                "browser_session_id": "PRIVATE-SESSION-456",
                "frame_id": "PRIVATE-FRAME-456",
                "page_steps": [{
                    "from_page": "/cart",
                    "to_page": "/checkout",
                    "loader_id": "PRIVATE-LOADER-456",
                    "unique_api_endpoints": ["GET /api/cart", "POST /api/cart/items"],
                }],
            }],
            "page_navigation_edges": [{
                "from_page": "/cart",
                "to_page": "/checkout",
                "observations": 1,
                "event_types": ["main_frame_navigation"],
                "relationship": "observed_navigation_only",
                "causality_proven": False,
            }],
            "dom_transitions": [{
                "page": "/cart",
                "transition_count": 2,
                "changed_features": ["button_added", "password_value_changed"],
            }],
            "browser_forms": [{
                "method": "POST",
                "endpoint": "/api/cart/items",
                "source_page": "/cart",
                "input_names": ["item_id", "authorization"],
                "values_redacted": True,
            }],
            "response_variations": [{
                "endpoint": "GET /api/cart",
                "statuses": [200, 403],
                "observations": 3,
                "interpretation": "state_or_input_dependent_response",
                "confirmed_vulnerability": False,
            }],
        },
    }

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )

    types = {node["type"] for node in graph["nodes"]}
    assert {
        "page", "browser_flow", "browser_flow_step",
        "browser_form", "dom_transition", "response_variation",
    } <= types
    edge_types = {edge["type"] for edge in graph["edges"]}
    assert {
        "initiates_observed_flow", "contains_observed_step", "calls_endpoint",
        "observed_before", "loads_endpoint", "loader_observed_request",
        "observed_navigation", "observed_dom_transition",
    } <= edge_types

    ordered_edges = [edge for edge in graph["edges"] if edge["type"] == "observed_before"]
    assert ordered_edges
    assert all(edge["attributes"]["causality_proven"] is False for edge in ordered_edges)
    navigation_edges = [edge for edge in graph["edges"] if edge["type"] == "observed_navigation"]
    assert navigation_edges
    assert all(edge["attributes"]["causality_proven"] is False for edge in navigation_edges)

    field_labels = {
        node["label"] for node in graph["nodes"] if node["type"] == "input_field"
    }
    assert "item_id" in field_labels
    assert "authorization" not in field_labels

    serialized = json.dumps(graph, ensure_ascii=False)
    for private_marker in (
        "PRIVATE-SESSION-123", "PRIVATE-SESSION-456",
        "PRIVATE-FRAME-123", "PRIVATE-FRAME-456",
        "PRIVATE-LOADER-456", "ephemeral-flow-id",
        "password_value_changed",
    ):
        assert private_marker not in serialized
    assert graph["summary"]["browser_flows"] == 1
    assert graph["summary"]["browser_flow_steps"] == 2
    assert graph["summary"]["browser_navigation_edges"] == 1


def test_graph_models_workflow_steps_invariants_and_input_field_links():
    context = {
        "urls_found": set(),
        "apis_found": set(),
        "js_endpoints": set(),
        "interesting_paths": set(),
        "browser_network_observations": [],
        "technologies": {},
        "surface_routing_plan": {},
        "forms_found": [{
            "url": "https://app.example.test/api/orders/review",
            "method": "POST",
            "source": "api_contract",
            "inputs": [
                {"name": "total_amount", "type": "number", "in": "body"},
                {"name": "order_status", "type": "string", "in": "body"},
                {"name": "authorization", "type": "string", "in": "header"},
            ],
        }],
        "business_logic_workflow_inventory": [{
            "workflow_name": "Order Review",
            "workflow_file": "order_review.json",
            "endpoint_steps": [
                {"step_id": "load-order", "method": "GET", "path": "/api/orders"},
                {"step_id": "review-order", "method": "POST", "path": "/api/orders/review"},
            ],
            "business_invariants_detected": [
                "price_and_amount_integrity",
                "workflow_state_transitions",
            ],
            "contains_state_changing_steps": True,
            "test_cases": [{
                "name": "Amount and status consistency",
                "target_step": "review-order",
                "target_method": "POST",
                "target_path": "/api/orders/review",
                "mutated_fields": ["total_amount", "order_status", "authorization"],
                "has_prerequisites": True,
                "assertion_type": "equals",
                "execution_skipped": True,
            }],
        }],
    }

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )

    by_type = {}
    for node in graph["nodes"]:
        by_type.setdefault(node["type"], []).append(node)
    assert len(by_type["workflow_step"]) == 2
    assert len(by_type["business_invariant"]) == 2
    assert len(by_type["workflow_test_case"]) == 1
    assert {node["label"] for node in by_type["input_field"]} == {
        "total_amount", "order_status",
    }

    edges = graph["edges"]
    assert any(edge["type"] == "declared_before" for edge in edges)
    assert all(
        edge["attributes"].get("causality_proven") is False
        for edge in edges if edge["type"] == "declared_before"
    )
    assert any(
        edge["type"] == "associated_with_invariant"
        and edge["attributes"]["association_basis"] == "field_name_semantics"
        for edge in edges
    )
    assert any(edge["type"] == "targets_workflow_step" for edge in edges)
    assert any(edge["type"] == "targets_input" for edge in edges)

    serialized = json.dumps(graph, ensure_ascii=False)
    assert "authorization" not in serialized
    assert graph["summary"]["workflow_steps"] == 2
    assert graph["summary"]["business_invariants"] == 2
    assert graph["summary"]["input_fields"] == 2


def test_graphql_root_fields_are_typed_as_operations_with_mutation_review():
    context = {
        "urls_found": set(),
        "apis_found": set(),
        "js_endpoints": set(),
        "interesting_paths": set(),
        "forms_found": [],
        "browser_network_observations": [],
        "technologies": {},
        "surface_routing_plan": {"detected_protocols": ["graphql"]},
        "graphql_schema_inventory": [{
            "url": "https://app.example.test/graphql",
            "root_types": {
                "queryType": "Query",
                "mutationType": "Mutation",
            },
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": ["getAccount", "listOrders"]},
                {"name": "Mutation", "kind": "OBJECT", "fields": ["updateAccount"]},
                {"name": "Account", "kind": "OBJECT", "fields": ["id", "displayName"]},
            ],
        }],
    }

    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )
    operations = [node for node in graph["nodes"] if node["type"] == "api_operation"]
    by_name = {node["label"]: node["attributes"] for node in operations}

    assert set(by_name) == {"getAccount", "listOrders", "updateAccount"}
    assert by_name["getAccount"]["operation_kind"] == "query"
    assert by_name["getAccount"]["operator_review_required"] is False
    assert by_name["updateAccount"]["operation_kind"] == "mutation"
    assert by_name["updateAccount"]["operator_review_required"] is True
    assert by_name["updateAccount"]["return_type_inferred"] is False
    assert graph["summary"]["api_operations"] == 3


def test_observation_reordering_does_not_invalidate_topology_fingerprint():
    def build_with_steps(steps):
        context = {
            "urls_found": set(),
            "apis_found": set(),
            "js_endpoints": set(),
            "interesting_paths": set(),
            "forms_found": [],
            "browser_network_observations": [],
            "technologies": {},
            "surface_routing_plan": {},
            "browser_workflow_graph": {
                "flows": [{
                    "source_page": "/dashboard",
                    "steps": steps,
                }],
                "endpoints": [
                    {
                        "key": "GET /api/a",
                        "methods": ["GET"],
                        "source_pages": ["/dashboard"],
                        "observations": 1,
                    },
                    {
                        "key": "POST /api/b",
                        "methods": ["POST"],
                        "source_pages": ["/dashboard"],
                        "observations": 1,
                    },
                ],
                "page_navigation_edges": [],
                "browser_sessions": [],
                "dom_transitions": [],
                "browser_forms": [],
                "response_variations": [],
            },
        }
        return build_application_graph(
            "https://app.example.test/",
            {},
            {"context": context, "vulnerabilities": []},
        )

    first = build_with_steps([
        {"method": "GET", "endpoint": "/api/a", "status": 200},
        {"method": "POST", "endpoint": "/api/b", "status": 201},
    ])
    reordered = build_with_steps([
        {"method": "POST", "endpoint": "/api/b", "status": 201},
        {"method": "GET", "endpoint": "/api/a", "status": 200},
    ])
    expanded = build_with_steps([
        {"method": "GET", "endpoint": "/api/a", "status": 200},
        {"method": "POST", "endpoint": "/api/b", "status": 201},
        {"method": "GET", "endpoint": "/api/new-route", "status": 200},
    ])

    assert first["fingerprint"] == reordered["fingerprint"]
    assert first["observation_fingerprint"] != reordered["observation_fingerprint"]
    assert first["full_fingerprint"] != reordered["full_fingerprint"]
    assert first["fingerprint"] != expanded["fingerprint"]


def test_application_graph_exposes_scope_fingerprint_and_changes_with_scope():
    context = {
        "urls_found": {"https://app.example.test/"},
        "apis_found": set(),
        "js_endpoints": set(),
        "interesting_paths": set(),
        "forms_found": [],
        "browser_network_observations": [],
        "technologies": {},
        "surface_routing_plan": {},
    }
    narrow = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )
    expanded = build_application_graph(
        "https://app.example.test/",
        {"scope_domains": "api.example.test"},
        {"context": context, "vulnerabilities": []},
    )
    assert narrow["scope_fingerprint"]
    assert expanded["scope_fingerprint"]
    assert narrow["scope_fingerprint"] != expanded["scope_fingerprint"]


def test_site_map_profile_exposes_only_owned_sanitized_adaptive_plan(tmp_path):
    app = _database_app(tmp_path)
    with app.app_context():
        db.create_all()
        user = User(
            username="site-plan-owner",
            email="site-plan-owner@example.test",
            password_hash="test-only",
        )
        db.session.add(user)
        db.session.flush()

        scan = Scan(
            id="site-plan-scan-1",
            target_url="https://app.example.test/",
            user_id=user.id,
            status="completed",
            results=json.dumps({
                "context": {
                    "adaptive_behavior_summary": {
                        "adaptive_plan_status": "ready",
                        "adaptive_plan_read_only_tasks": 4,
                        "planned_points_matched": 3,
                        "planned_points_selected": 2,
                        "planned_points_tested": 2,
                        "input_points_found": 8,
                        "input_points_tested": 2,
                        "probes_sent": 11,
                        "requests_sent": 11,
                        "skipped_sensitive": 1,
                        "skipped_high_risk_route": 2,
                        "skipped_stateful": 1,
                        "skipped_out_of_scope": 0,
                        "candidate_count": 1,
                        "confirmed_anomalies": 0,
                        "plan_driven_point_ordering": True,
                        "untrusted_extra": "must not be exposed",
                    },
                },
                "site_intelligence": {
                    "adaptive_test_plan": {
                        "version": 1,
                        "status": "ready",
                        "strategy": "evidence_weighted_non_executing",
                        "execution_performed": False,
                        "summary": {
                            "tasks": 1,
                            "approval_required": 1,
                            "read_only_candidates": 0,
                            "passive_reviews": 0,
                        },
                        "tasks": [{
                            "id": "task-1",
                            "family": "authorization_boundary_review",
                            "target_type": "api_endpoint",
                            "target_locator": "https://app.example.test/admin/users",
                            "target_label": "Admin users",
                            "method": "GET",
                            "priority_score": 82,
                            "priority_band": "critical",
                            "decision": "requires_operator_approval",
                            "approval_required": True,
                            "execution_performed": False,
                            "reasons": ["Critical route classification."],
                            "approval_reasons": ["Operator approval is required."],
                            "candidate_modules": ["AccessControlModule"],
                            "untrusted_extra": "must not be exposed",
                        }],
                    }
                }
            }, ensure_ascii=False),
        )
        db.session.add(scan)
        db.session.flush()

        profile = SiteProfile(
            owner_id=user.id,
            profile_key="a" * 64,
            canonical_origin="https://app.example.test",
            scope_fingerprint="b" * 64,
            graph_fingerprint="c" * 64,
            graph_json=json.dumps({"nodes": [], "edges": [], "summary": {}}),
            scan_count=1,
            last_scan_id=scan.id,
            last_scan_status="completed",
        )
        db.session.add(profile)
        db.session.commit()

        owned = get_site_profile_for_owner(user.id, profile.id)
        denied = get_site_profile_for_owner(user.id + 999, profile.id)

        assert owned is not None
        runtime = owned["adaptive_behavior_summary"]
        assert runtime["planned_points_matched"] == 3
        assert runtime["planned_points_selected"] == 2
        assert runtime["planned_points_tested"] == 2
        assert runtime["plan_driven_point_ordering"] is True
        assert "untrusted_extra" not in repr(runtime)
        plan = owned["adaptive_test_plan"]
        assert plan["status"] == "ready"
        assert plan["execution_performed"] is False
        assert plan["summary"]["approval_required"] == 1
        assert len(plan["tasks"]) == 1
        assert plan["tasks"][0]["approval_required"] is True
        assert plan["tasks"][0]["execution_performed"] is False
        assert "untrusted_extra" not in repr(plan)
        assert denied is None



def test_graph_maps_crawler_static_resources_separately_from_routes():
    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {
            "context": {
                "urls_found": {"https://app.example.test/", "https://app.example.test/products"},
                "interesting_paths": [], "js_endpoints": set(), "apis_found": set(),
                "asset_references": {
                    "https://app.example.test/css/custom.css",
                    "https://app.example.test/js/runtime.js",
                },
            },
            "vulnerabilities": [],
        },
    )
    routes = [node for node in graph["nodes"] if node["type"] == "route"]
    assets = [node for node in graph["nodes"] if node["type"] == "static_asset"]
    assert {node["locator"] for node in routes} == {
        "https://app.example.test/", "https://app.example.test/products"
    }
    assert {node["locator"] for node in assets} == {
        "https://app.example.test/css/custom.css", "https://app.example.test/js/runtime.js"
    }
    assert all(node["attributes"].get("method") == "GET" for node in routes)
    assert graph["summary"]["static_assets"] == 2
    asset_keys = {node["key"] for node in assets}
    assert all(edge["type"] == "serves_asset" for edge in graph["edges"] if edge["target_key"] in asset_keys)
