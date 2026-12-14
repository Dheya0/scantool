"""Correlation and evidence verification integration contracts."""

from types import SimpleNamespace

from scanner.engine_contracts import initialize_pipeline, record_pipeline_stage
from scanner.scanner_core import EthicalSecurityScannerV7


def test_finding_is_linked_to_route_then_evidence_is_validated_without_active_retest():
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.target_url = "https://app.example.test/"
    engine.allowed_hosts = {"app.example.test"}
    engine.network_policy = SimpleNamespace(allowed_http_ports={80, 443})
    engine._application_graph = {
        "fingerprint": "application-graph-fingerprint",
        "nodes": [
            {
                "key": "route-account",
                "type": "route",
                "locator": "https://app.example.test/accounts/{id}",
                "attributes": {},
            },
            {
                "key": "form-account",
                "type": "form",
                "locator": "https://app.example.test/accounts/{id}#form",
                "attributes": {},
            },
            {
                "key": "field-email",
                "type": "input_field",
                "locator": "field:email",
                "attributes": {},
            },
        ],
        "edges": [
            {"source_key": "route-account", "target_key": "form-account", "type": "accepts_input"},
            {"source_key": "form-account", "target_key": "field-email", "type": "contains_input"},
        ],
    }
    engine.results = {
        "vulnerabilities": [{
            "name": "Account response configuration observed",
            "severity": "Info",
            "evidence": {
                "url": "https://app.example.test/accounts/12345678",
                "header_name": "content-type",
                "header_value": "application/json",
                "response_status": 200,
                "corroborating_observations": [{
                    "url": "https://app.example.test/accounts/12345678",
                    "header_name": "content-type",
                    "header_value": "application/json",
                    "response_status": 200,
                }],
            },
            "source_module": "SecurityHeadersModule",
            "source_modules": ["SecurityHeadersModule", "InformationDisclosureModule"],
            "evidence_refs": [
                {"id": "EVD-1", "source_module": "SecurityHeadersModule", "fingerprint": "a" * 64},
                {"id": "EVD-2", "source_module": "InformationDisclosureModule", "fingerprint": "b" * 64},
            ],
        }],
    }

    correlation = engine._correlate_findings_with_application_graph()
    verification = engine._verify_findings()
    finding = engine.results["vulnerabilities"][0]

    assert correlation["linked_to_application_assets"] == 1
    assert finding["correlation"]["application_asset_key"] == "route-account"
    assert finding["correlation"]["related_input_field_keys"] == ["field-email"]
    assert verification["evidence_supported"] == 1
    assert verification["cross_engine_corroborated"] == 1
    assert finding["verification"]["active_verification_performed"] is False
    assert finding["verification"]["evidence_integrity_status"] == "evidence_supported"
    assert finding["verification"]["verification_status"] == "candidate"
    assert finding["verification"]["verification_mode"] == "candidate_requires_strategy"


def test_pipeline_stage_records_keep_partial_graphs_distinct_from_success():
    results = {}
    pipeline = initialize_pipeline(results)
    record_pipeline_stage(results, "discovery", "completed", {"routes": 2})
    record_pipeline_stage(results, "application_graph", "partial", {"omitted_edges": 1})
    record_pipeline_stage(results, "detection", "completed", {"modules": 2})

    assert pipeline["stages"]["discovery"]["status"] == "completed"
    assert pipeline["stages"]["application_graph"]["status"] == "partial"
    assert pipeline["status"] == "partial"
