"""Evidence references retain source and location without copying sensitive bodies."""
import logging
import threading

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
