"""P2/P3 regression tests for stable findings and adaptive coverage memory."""

import hashlib

from scanner.adaptive_test_planner import build_adaptive_test_plan
from scanner.finding_intelligence import (
    build_evidence_reference,
    build_finding_identity,
    canonicalize_locator,
    classify_finding_lifecycle,
    rebuild_finding_collections,
)
from scanner.finding_quality import assess_evidence
from scanner.modules.AdaptiveBehaviorModule import AdaptiveBehaviorModule


def _input_fingerprint(points):
    values = sorted({
        AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
        for point in points
    })
    return hashlib.sha256("|".join(values).encode("utf-8", "replace")).hexdigest()


def _point(parameter="q", method="get", path="/search"):
    return {
        "url": f"https://target.example.test{path}",
        "method": method,
        "param": parameter,
        "input_location": "query",
        "body_kind": "none",
        "context": {},
    }


def _adaptive_task(decision="read_only_candidate", *, memory=None):
    return {
        "id": "adaptive-task-0001",
        "family": "api_input_contract_review",
        "target_asset_key": "asset-123",
        "target_fingerprint": "a" * 64,
        "evidence_fingerprint": "b" * 64,
        "target_locator": "https://target.example.test/search",
        "method": "GET",
        "priority_score": 70,
        "decision": decision,
        "execution_performed": False,
        "candidate_modules": ["AdaptiveBehaviorModule"],
        "memory": memory or {},
    }


def test_finding_identity_ignores_titles_query_values_and_default_ports():
    left = build_finding_identity(
        "Potential SQL Injection",
        "CWE-089",
        {
            "url": "https://user:secret@target.example.test:443/search?q=private-value#result",
            "method": "GET",
            "parameter": "q",
            "input_location": "query",
        },
        "SQLInjectionModule",
    )
    right = build_finding_identity(
        "SQLi detected",
        "89",
        {
            "url": "https://target.example.test/search?other=changed",
            "method": "get",
            "parameter": "q",
            "input_location": "query",
        },
        "AnotherDetectionEngine",
    )

    assert left["identity_key"] == right["identity_key"]
    assert left["finding_id"] == right["finding_id"]
    assert left["asset_locator"] == "https://target.example.test/search"
    assert "secret" not in str(left)
    assert "private-value" not in str(left)
    assert canonicalize_locator("https://target.example.test/search?a=1") == (
        "https://target.example.test/search"
    )


def test_finding_identity_keeps_distinct_methods_parameters_and_locations_separate():
    base = {
        "url": "https://target.example.test/items?id=1",
        "parameter": "id",
        "input_location": "query",
    }
    original = build_finding_identity("SQL Injection", "CWE-89", base)
    post = build_finding_identity(
        "SQL Injection", "CWE-89", {**base, "method": "POST"}
    )
    other_param = build_finding_identity(
        "SQL Injection", "CWE-89", {**base, "parameter": "item_id"}
    )
    body = build_finding_identity(
        "SQL Injection", "CWE-89", {**base, "input_location": "body"}
    )
    other_weakness = build_finding_identity("SQL Injection", "CWE-943", base)

    assert len({
        original["identity_key"], post["identity_key"],
        other_param["identity_key"], body["identity_key"],
        other_weakness["identity_key"],
    }) == 5


def test_unlocated_observations_from_different_engines_are_not_assumed_same_asset():
    left = build_finding_identity("Unexpected behavior", None, {}, "EngineA")
    right = build_finding_identity("Unexpected behavior", None, {}, "EngineB")
    assert left["identity_key"] != right["identity_key"]


def test_evidence_reference_contains_a_pointer_not_raw_request_data():
    reference = build_evidence_reference(
        "FND-1234567890abcdef12345678",
        "SQLInjectionModule",
        "a" * 64,
        "2026-12-13T10:00:00+00:00",
    )
    assert reference["id"].startswith("EVD-")
    assert reference["fingerprint"] == "a" * 64
    assert "payload" not in str(reference).lower()
    assert "request_body" not in str(reference).lower()


def test_status_code_and_latency_alone_do_not_upgrade_evidence():
    assessment = assess_evidence({
        "url": "https://target.example.test/search",
        "parameter": "q",
        "payload_sent": "probe",
        "status_code": 200,
        "response_time_ms": 120,
        "measured_latency": 120,
    })
    assert assessment["level"] == "location_only"
    assert assessment["strength"] == "limited"
    assert assessment["confidence_cap"] == 0.60


def test_equal_baseline_and_probe_are_not_a_differential_result():
    assessment = assess_evidence({
        "url": "https://target.example.test/search",
        "parameter": "q",
        "payload_sent": "probe",
        "baseline_status": 200,
        "probe_status": 200,
        "baseline_length": 1200,
        "probe_length": 1200,
        "baseline_latency": 100,
        "probe_latency": 101,
    })
    assert assessment["level"] == "location_only"
    assert assessment["confidence_cap"] == 0.60


def test_material_baseline_probe_difference_is_differential_evidence():
    assessment = assess_evidence({
        "url": "https://target.example.test/search",
        "parameter": "q",
        "payload_sent": "probe",
        "baseline_status": 200,
        "probe_status": 500,
    })
    assert assessment["level"] == "differential_response"
    assert assessment["strength"] == "strong"


def test_task_cannot_be_marked_clean_when_matched_points_exceed_selected_points():
    fingerprints = [f"{index:064x}" for index in range(25)]
    task = {
        "task_id": "t-1",
        "matched_points": 25,
        "selected_points": 20,
        "tested_points": 20,
        "point_fingerprints": fingerprints,
        "prior_tested_point_fingerprints": [],
        "tested_point_fingerprints": fingerprints[:20],
        "tracking_truncated": False,
        "outcomes": [],
    }
    result = AdaptiveBehaviorModule._finalize_task_execution_ledger({"t-1": task})[0]
    assert result["result_state"] == "partially_assessed"
    assert result["coverage_complete"] is False


def test_task_becomes_clean_after_prior_and_current_runs_cover_every_point():
    fingerprints = [f"{index:064x}" for index in range(25)]
    task = {
        "task_id": "t-1",
        "matched_points": 25,
        "selected_points": 5,
        "tested_points": 5,
        "point_fingerprints": fingerprints,
        "prior_tested_point_fingerprints": fingerprints[:20],
        "tested_point_fingerprints": fingerprints[20:],
        "tracking_truncated": False,
        "input_fingerprint": "c" * 64,
        "outcomes": [],
    }
    result = AdaptiveBehaviorModule._finalize_task_execution_ledger({"t-1": task})[0]
    assert result["result_state"] == "assessed_no_anomaly"
    assert result["coverage_complete"] is True
    assert len(result["tested_point_fingerprints"]) == 25
    assert result["input_fingerprint"] == "c" * 64


def test_partially_assessed_task_skips_clean_points_and_selects_new_inputs():
    point_a = _point("q")
    point_b = _point("page")
    fingerprint_a = AdaptiveBehaviorModule._adaptive_point_fingerprint(point_a)
    plan = {
        "status": "ready",
        "tasks": [_adaptive_task(memory={
            "same_target_fingerprint": True,
            "same_evidence_fingerprint": True,
            "tested_point_fingerprints": [fingerprint_a],
        })],
    }

    ordered, metrics = AdaptiveBehaviorModule._prioritize_points_with_plan(
        [point_a, point_b], plan
    )
    by_parameter = {item["param"]: item for item in ordered}

    assert by_parameter["q"].get("_adaptive_test_deferred")
    assert by_parameter["q"]["_adaptive_test_plan"]["task_ids"] == []
    assert by_parameter["page"]["_adaptive_test_plan"]["task_ids"] == ["adaptive-task-0001"]
    assert metrics["previously_tested_points_skipped"] == 1


def test_asset_change_invalidates_previous_per_input_test_hashes():
    point = _point("q")
    fingerprint = AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
    plan = {
        "status": "ready",
        "tasks": [_adaptive_task(memory={
            "same_target_fingerprint": False,
            "same_evidence_fingerprint": False,
            "tested_point_fingerprints": [fingerprint],
        })],
    }
    ordered, _ = AdaptiveBehaviorModule._prioritize_points_with_plan([point], plan)
    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["adaptive-task-0001"]
    assert not ordered[0].get("_adaptive_test_deferred")


def test_deferred_clean_task_is_reopened_when_input_set_changes():
    old_point = _point("old")
    current_point = _point("new")
    plan = {
        "status": "ready",
        "tasks": [_adaptive_task("deferred_known_clean", memory={
            "input_fingerprint": _input_fingerprint([old_point]),
            "same_target_fingerprint": True,
            "same_evidence_fingerprint": True,
            "tested_point_fingerprints": [
                AdaptiveBehaviorModule._adaptive_point_fingerprint(old_point)
            ],
        })],
    }

    ordered, metrics = AdaptiveBehaviorModule._prioritize_points_with_plan(
        [current_point], plan
    )
    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["adaptive-task-0001"]
    assert not ordered[0].get("_adaptive_test_deferred")
    assert metrics["adaptive_plan_revalidated_tasks"] == 1


def test_deferred_clean_task_stays_deferred_only_when_input_set_matches():
    point = _point("q")
    plan = {
        "status": "ready",
        "tasks": [_adaptive_task("deferred_known_clean", memory={
            "input_fingerprint": _input_fingerprint([point]),
            "same_target_fingerprint": True,
            "same_evidence_fingerprint": True,
            "tested_point_fingerprints": [
                AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
            ],
        })],
    }

    ordered, metrics = AdaptiveBehaviorModule._prioritize_points_with_plan([point], plan)
    assert ordered[0].get("_adaptive_test_deferred")
    assert metrics["adaptive_plan_deferred_tasks"] == 1


def test_clean_memory_expires_and_due_points_are_retested():
    point = _point("q")
    fingerprint = AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
    plan = {
        "status": "ready",
        "tasks": [_adaptive_task(memory={
            "previous_state": "assessed_no_anomaly",
            "due": True,
            "same_target_fingerprint": True,
            "same_evidence_fingerprint": True,
            "tested_point_fingerprints": [fingerprint],
        })],
    }

    ordered, _ = AdaptiveBehaviorModule._prioritize_points_with_plan([point], plan)
    assert ordered[0]["_adaptive_test_plan"]["task_ids"] == ["adaptive-task-0001"]
    assert not ordered[0].get("_adaptive_test_deferred")


def test_task_ledger_does_not_reuse_test_history_after_asset_change():
    point = _point("q")
    point["_adaptive_test_plan"] = {
        "task_ids": ["adaptive-task-0001"],
        "observed_task_ids": ["adaptive-task-0001"],
    }
    task = _adaptive_task(memory={
        "same_target_fingerprint": False,
        "same_evidence_fingerprint": False,
        "previous_state": "assessed_no_anomaly",
        "due": False,
        "tested_point_fingerprints": [
            AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
        ],
    })
    ledger = AdaptiveBehaviorModule._build_task_execution_ledger(
        {"tasks": [task]}, [point], [point]
    )
    assert ledger["adaptive-task-0001"]["prior_tested_point_fingerprints"] == []


def test_task_ledger_does_not_keep_clean_history_past_review_expiry():
    point = _point("q")
    point["_adaptive_test_plan"] = {
        "task_ids": ["adaptive-task-0001"],
        "observed_task_ids": ["adaptive-task-0001"],
    }
    task = _adaptive_task(memory={
        "same_target_fingerprint": True,
        "same_evidence_fingerprint": True,
        "previous_state": "assessed_no_anomaly",
        "due": True,
        "tested_point_fingerprints": [
            AdaptiveBehaviorModule._adaptive_point_fingerprint(point)
        ],
    })
    ledger = AdaptiveBehaviorModule._build_task_execution_ledger(
        {"tasks": [task]}, [point], [point]
    )
    assert ledger["adaptive-task-0001"]["prior_tested_point_fingerprints"] == []


def test_static_source_asset_is_not_misrepresented_as_a_tested_request():
    result = build_finding_identity(
        "Potential DOM XSS",
        "CWE-79",
        {
            "source_url": "https://target.example.test/assets/app.js",
            "source": "location.hash",
            "sink": "innerHTML",
        },
        "DOMXSSModule",
    )
    assert result["asset_locator"] == "https://target.example.test/assets/app.js"
    assert result["source_locator"] == "https://target.example.test/assets/app.js"
    assert result["request_locator"] == ""
    assert result["request_reference"] is None
    assert result["request_method"] is None


def test_request_and_static_source_are_linked_as_separate_assets(monkeypatch):
    import logging
    from types import SimpleNamespace

    import scanner.scanner_core as core
    from scanner.scanner_core import EthicalSecurityScannerV7

    engine = object.__new__(EthicalSecurityScannerV7)
    engine.target_url = "https://target.example.test/"
    engine.allowed_hosts = {"target.example.test"}
    engine.network_policy = SimpleNamespace(allowed_http_ports={80, 443})
    engine.logger = logging.getLogger("finding-linkage-tests")
    engine._application_graph = {
        "fingerprint": "f" * 64,
        "nodes": [
            {
                "key": "route-1",
                "type": "api_endpoint",
                "locator": "https://target.example.test/search",
                "fingerprint": "a" * 64,
                "attributes": {},
            },
            {
                "key": "js-1",
                "type": "javascript_asset",
                "locator": "https://target.example.test/assets/app.js",
                "fingerprint": "b" * 64,
                "attributes": {},
            },
            {
                "key": "form-1",
                "type": "form",
                "locator": "https://target.example.test/search",
                "attributes": {},
            },
            {
                "key": "field-1",
                "type": "input_field",
                "locator": "https://target.example.test/search",
                "label": "q",
                "attributes": {"name": "q"},
            },
        ],
        "edges": [
            {"source_key": "route-1", "target_key": "form-1", "type": "accepts_input"},
            {"source_key": "form-1", "target_key": "field-1", "type": "contains_input"},
        ],
    }
    engine.results = {
        "vulnerabilities": [{
            "finding_id": "FND-1234567890abcdef12345678",
            "request_reference": "REQ-1234567890abcdef12345678",
            "request_method": "GET",
            "request_locator": "https://target.example.test/search",
            "parameter": "q",
            "input_location": "query",
            "source_modules": ["DOMXSSModule"],
            "evidence_refs": [{"id": "EVD-1", "source_module": "DOMXSSModule"}],
            "evidence": {
                "url": "https://target.example.test/search?q=secret-value",
                "source_url": "https://target.example.test/assets/app.js",
                "parameter": "q",
            },
        }],
    }

    summary = engine._correlate_findings_with_application_graph()
    finding = engine.results["vulnerabilities"][0]

    assert summary["linked_to_application_assets"] == 1
    assert summary["linked_to_source_assets"] == 1
    assert summary["linked_to_original_requests"] == 1
    assert finding["asset_linkage"]["asset_key"] == "route-1"
    assert finding["request_linkage"]["locator"] == "https://target.example.test/search"
    assert finding["request_linkage"]["query_values_retained"] is False
    assert finding["evidence_provenance"]["source_asset_key"] == "js-1"
    assert finding["request_linkage"]["related_input_field_keys"] == ["field-1"]
    assert "secret-value" not in str(finding["request_linkage"])


def test_cors_probe_matrix_requires_credentialed_origin_reflection():
    assessment = assess_evidence({
        "url": "https://target.example.test/api",
        "probes": [
            {
                "origin": "https://one.invalid",
                "allow_origin": "https://trusted.example.test",
                "allow_credentials": "false",
            },
            {
                "origin": "https://two.invalid",
                "allow_origin": "https://trusted.example.test",
                "allow_credentials": "false",
            },
        ],
    })
    assert assessment["level"] == "structured_observation"
    assert assessment["strength"] == "moderate"


def test_asset_behavior_change_invalidates_clean_adaptive_memory():
    from scanner.adaptive_test_planner import build_adaptive_test_plan

    route = {
        "key": "route-1",
        "type": "route",
        "locator": "https://target.example.test/search",
        "fingerprint": "a" * 64,
        "attributes": {"method": "GET", "route_risk": "standard"},
    }
    form = {
        "key": "form-1",
        "type": "form",
        "locator": "https://target.example.test/search",
        "fingerprint": "b" * 64,
        "attributes": {},
    }
    field = {
        "key": "field-1",
        "type": "input_field",
        "locator": "https://target.example.test/search",
        "fingerprint": "c" * 64,
        "label": "q",
        "attributes": {"name": "q", "field_type": "text"},
    }
    base_graph = {
        "completeness": {"complete": True},
        "nodes": [route, form, field],
        "edges": [
            {"source_key": "route-1", "target_key": "form-1", "type": "accepts_input"},
            {"source_key": "form-1", "target_key": "field-1", "type": "contains_input"},
        ],
    }
    first_plan = build_adaptive_test_plan(base_graph, baseline={
        "asset_fingerprints": {"route-1": "a" * 64},
    })
    first_task = next(
        item for item in first_plan["tasks"]
        if item["family"] == "api_input_contract_review"
    )
    memory = {
        first_task["id"]: {
            "result_state": "assessed_no_anomaly",
            "target_fingerprint": first_task["target_fingerprint"],
            "evidence_fingerprint": first_task["evidence_fingerprint"],
            "behavior_fingerprint": first_task["behavior_fingerprint"],
            "due": False,
            "input_fingerprint": "d" * 64,
            "tested_point_fingerprints": ["e" * 64],
        }
    }

    changed_graph = {
        **base_graph,
        "nodes": [
            *base_graph["nodes"],
            {
                "key": "variation-1",
                "type": "response_variation",
                "locator": "https://target.example.test/search",
                "fingerprint": "f" * 64,
                "attributes": {
                    "statuses": [200, 500],
                    "observations": 3,
                    "confirmed_vulnerability": False,
                },
            },
        ],
        "edges": [
            *base_graph["edges"],
            {
                "source_key": "route-1",
                "target_key": "variation-1",
                "type": "has_response_variation",
            },
        ],
    }
    second_plan = build_adaptive_test_plan(changed_graph, baseline={
        "asset_fingerprints": {"route-1": "a" * 64},
        "adaptive_task_memories": memory,
    })
    second_task = next(
        item for item in second_plan["tasks"]
        if item["id"] == first_task["id"]
    )

    assert second_task["behavior_fingerprint"] != first_task["behavior_fingerprint"]
    assert second_task["memory"]["same_behavior_fingerprint"] is False
    assert second_task["memory"]["same_evidence_fingerprint"] is False
    assert second_task["decision"] == "read_only_candidate"



def test_finding_lifecycle_separates_discovery_candidate_and_evidence_supported():
    discovery = {
        "name": "Interesting response header",
        "origin_stage": "discovery",
        "detection_origin": "passive_discovery_observation",
        "observation_origins": [{
            "module": "UniversalCrawlerModule",
            "origin": "passive_discovery_observation",
        }],
    }
    candidate = {
        "name": "Potential injection",
        "origin_stage": "detection",
        "detection_origin": "detection_engine",
        "observation_origins": [{
            "module": "SQLInjectionModuleV5",
            "origin": "detection_engine",
        }],
        "verification": {
            "verification_status": "manual_review_required",
            "active_verification_performed": False,
        },
    }
    verified = {
        "name": "Response-backed injection evidence",
        "origin_stage": "detection",
        "detection_origin": "detection_engine",
        "observation_origins": [{
            "module": "SQLInjectionModuleV5",
            "origin": "detection_engine",
        }],
        "verification": {
            "verification_status": "evidence_supported",
            "active_verification_performed": False,
        },
    }

    results = {"vulnerabilities": [discovery, candidate, verified]}
    summary = rebuild_finding_collections(results)

    assert classify_finding_lifecycle(discovery) == "discovery_observation"
    assert classify_finding_lifecycle(candidate) == "candidate"
    assert classify_finding_lifecycle(verified) == "verified"
    assert summary["discovery_observations"] == 1
    assert summary["candidate_findings"] == 1
    assert summary["verified_findings"] == 1
    assert results["discovery_observations"] == [discovery]
    assert results["candidate_findings"] == [candidate]
    assert results["verified_findings"] == [verified]
    assert len(results["vulnerabilities"]) == 3


def test_discovery_candidate_never_promotes_to_verified_without_detector_provenance():
    finding = {
        "name": "Potential server behavior",
        "origin_stage": "discovery",
        "detection_origin": "passive_discovery_observation",
        "observation_origins": [{
            "module": "UniversalCrawlerModule",
            "origin": "passive_discovery_observation",
        }],
        "verification": {
            "verification_status": "evidence_supported",
            "active_verification_performed": False,
        },
    }

    assert classify_finding_lifecycle(finding) == "discovery_observation"
