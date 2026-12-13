"""Evidence references retain source and location without copying sensitive bodies."""
import logging
import threading
from types import SimpleNamespace

import scanner.scanner_core as core
from scanner.finding_intelligence import build_evidence_reference, build_response_reference
from scanner.scanner_core import EthicalSecurityScannerV7


def test_response_reference_is_a_safe_pointer_not_a_response_body():
    response = build_response_reference({
        "response_status": 200,
        "content_type": "application/json",
        "body_hash": "a" * 64,
        "header_name": "set-cookie",
        "header_value": "session=private-session-value",
    })

    encoded = str(response)
    assert response["id"].startswith("RSP-")
    assert response["status_code"] == 200
    assert "private-session-value" not in encoded
    assert "session=" not in encoded


def test_evidence_reference_links_request_response_asset_and_location_without_secrets():
    response = build_response_reference({
        "status_code": 403,
        "response_hash": "b" * 64,
    })
    reference = build_evidence_reference(
        "FND-123",
        "AccessControlModule",
        "c" * 64,
        "2026-12-13T14:00:00+00:00",
        source_stage="detection",
        request_reference="REQ-123",
        response_reference=response,
        asset_locator="https://app.example.test/account/7?session=do-not-store",
        location={
            "endpoint_locator": "https://app.example.test/account/7",
            "method": "GET",
            "parameter": "id",
            "input_location": "query",
            "line": 42,
            "dom_path": "#account > input[name=id]",
            "payload": "must-not-be-copied",
        },
    )

    encoded = str(reference)
    assert reference["id"].startswith("EVD-")
    assert reference["request_reference"] == "REQ-123"
    assert reference["response_reference"] == response["id"]
    assert reference["asset_locator"] == "https://app.example.test/account/7"
    assert reference["location"]["line"] == 42
    assert "payload" not in reference["location"]
    assert "do-not-store" not in encoded
    assert "must-not-be-copied" not in encoded


def test_finding_merge_preserves_per_engine_observation_provenance(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.vulnerability_lock = threading.Lock()
    engine.results = {"vulnerabilities": [], "risk_score": 0}
    engine.logger = logging.getLogger("evidence-provenance-tests")

    evidence = {
        "url": "https://app.example.test/search",
        "method": "GET",
        "parameter": "q",
        "input_location": "query",
        "status_code": 200,
        "response_hash": "d" * 64,
        "line": 17,
        "dom_path": "#search input[name=q]",
        "payload_sent": "private-probe",
        "response_excerpt": "private-response",
    }
    args = (
        "Reflected input candidate",
        "Medium",
        "Input-dependent response observed.",
        "CWE-79",
        "Encode output for its context.",
        evidence,
    )
    engine.add_vulnerability(*args, confidence=0.7, source_module="EngineA")
    engine.add_vulnerability(*args, confidence=0.7, source_module="EngineB")

    assert len(engine.results["vulnerabilities"]) == 1
    finding = engine.results["vulnerabilities"][0]
    observations = finding["evidence_provenance"]["observations"]
    assert len(observations) == 2
    assert {item["source_module"] for item in observations} == {"EngineA", "EngineB"}
    assert all(item["request_reference"] for item in observations)
    assert all(item["response_reference"]["id"].startswith("RSP-") for item in observations)
    assert all(item["location"]["line"] == 17 for item in observations)



def test_request_coverage_observation_retains_only_scoped_input_names_and_auth_state():
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.target_url = "https://app.example.test/"
    engine.allowed_hosts = {"app.example.test"}
    engine.network_policy = SimpleNamespace(allowed_http_ports={80, 443})
    engine.vulnerability_lock = threading.Lock()
    engine.results = {}
    engine.logger = logging.getLogger("request-coverage-tests")
    engine._authentication_context_state = "authentication_configured_unverified"

    url = (
        "https://app.example.test/search?q=private-query"
        "&access_token=private-token&csrf=private-csrf"
    )
    kwargs = {
        "params": {"sort": "private-sort", "api_key": "private-key"},
        "json": {
            "profile": {"display_name": "private-name"},
            "password": "private-password",
            "sessionToken": "private-session-token",
        },
    }
    names = engine._request_input_names(url, kwargs)

    assert {(item["name"], item["location"]) for item in names} == {
        ("q", "query"),
        ("sort", "query"),
        ("profile", "body"),
        ("profile.display_name", "body"),
    }
    encoded_names = repr(names)
    for secret in (
        "private-query", "private-token", "private-csrf", "private-sort",
        "private-key", "private-name", "private-password", "private-session-token",
    ):
        assert secret not in encoded_names

    engine._record_asset_request_observation(
        "GET", url, "SQLInjectionModuleV5", "detection", names,
        "response_received", response=SimpleNamespace(status_code=200),
        probe_kind="baseline",
    )
    # A later transport retry fails, but must not erase the earlier successful
    # target response for this exact module/asset/input/auth-context tuple.
    engine._record_asset_request_observation(
        "GET", url, "SQLInjectionModuleV5", "detection", names,
        "request_failed", response=None, probe_kind="baseline",
    )
    observations = engine.results["request_test_observations"]
    assert len(observations) == 1
    record = observations[0]
    assert record["attempt_count"] == 2
    assert record["successful_attempt_count"] == 1
    assert record["failed_attempt_count"] == 1
    assert record["outcome"] == "response_received"
    assert record["status_code"] == 200
    assert record["asset_locator"] == "https://app.example.test/search"
    assert record["authentication_context"] == "authentication_configured_unverified"
    assert record["module"] == "SQLInjectionModuleV5"
    assert record["stage"] == "detection"
    serialized = repr(record)
    for secret in (
        "private-query", "private-token", "private-csrf", "private-sort",
        "private-key", "private-name", "private-password", "private-session-token",
    ):
        assert secret not in serialized


def test_framework_orchestration_request_is_not_attributed_to_detector_coverage():
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.target_url = "https://app.example.test/"
    engine.allowed_hosts = {"app.example.test"}
    engine.network_policy = SimpleNamespace(allowed_http_ports={80, 443})
    engine.vulnerability_lock = threading.Lock()
    engine.results = {}
    engine.logger = logging.getLogger("request-coverage-tests")
    engine._authentication_context_state = "unauthenticated"

    engine._record_asset_request_observation(
        "GET", "https://app.example.test/", "orchestration", "detection",
        [], "response_received", response=SimpleNamespace(status_code=200),
    )

    assert engine.results.get("request_test_observations", []) == []



def _finding_engine(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.vulnerability_lock = threading.Lock()
    engine.results = {"vulnerabilities": [], "risk_score": 0}
    engine.logger = logging.getLogger("evidence-corroboration-tests")
    return engine


def _independent_evidence(marker):
    return {
        "url": "https://app.example.test/search",
        "method": "GET",
        "parameter": "q",
        "input_location": "query",
        "payload_sent": "probe-" + marker,
        "response_marker": "reflected-" + marker,
        "response_hash": (marker.encode("ascii").hex() * 32)[:64],
    }


def test_confidence_increases_only_after_independent_engine_proof(monkeypatch):
    engine = _finding_engine(monkeypatch)
    common = (
        "Reflected input",
        "Medium",
        "The response contained a probe-specific marker.",
        "CWE-79",
        "Encode output for its context.",
    )
    engine.add_vulnerability(
        *common, _independent_evidence("a"),
        confidence=0.70, source_module="EngineA",
    )
    engine.add_vulnerability(
        *common, _independent_evidence("b"),
        confidence=0.70, source_module="EngineB",
    )

    summary = engine._verify_findings()
    finding = engine.results["vulnerabilities"][0]

    assert summary["cross_engine_corroborated"] == 1
    assert finding["verification"]["cross_engine_corroborated"] is True
    assert finding["confidence_before_corroboration"] == 0.70
    assert finding["confidence"] == 0.74
    assert finding["corroboration_confidence_adjustment"]["applied"] is True
    assert finding["finding_state"] == "verified"
    assert engine.results["finding_intelligence_summary"]["verified_findings"] == 1


def test_repeated_same_proof_from_different_engines_does_not_raise_confidence(monkeypatch):
    engine = _finding_engine(monkeypatch)
    common = (
        "Reflected input",
        "Medium",
        "The response contained a probe-specific marker.",
        "CWE-79",
        "Encode output for its context.",
    )
    evidence = _independent_evidence("same")
    engine.add_vulnerability(
        *common, evidence, confidence=0.70, source_module="EngineA",
    )
    engine.add_vulnerability(
        *common, evidence, confidence=0.70, source_module="EngineB",
    )

    summary = engine._verify_findings()
    finding = engine.results["vulnerabilities"][0]

    assert summary["cross_engine_corroborated"] == 0
    assert finding["verification"]["corroboration_reason"] == "no_distinct_cross_engine_proof_pair"
    assert finding["confidence"] == 0.70
    assert finding["corroboration_confidence_adjustment"]["applied"] is False
    assert finding["finding_state"] == "verified"
