"""Tests for the unified module and pipeline contracts."""

from scanner.engine_contracts import (
    initialize_pipeline,
    normalize_module_outcome,
    record_pipeline_stage,
    verify_finding_evidence,
)


def test_legacy_and_current_module_outcomes_normalize_to_one_contract():
    legacy = normalize_module_outcome(None)
    current = normalize_module_outcome({
        "module_status": "partial",
        "reason_code": "optional_backend_unavailable",
        "reason": "Dependency is unavailable.",
        "artifacts": {"routes": 4},
    })

    assert legacy["module_status"] == "completed"
    assert legacy["legacy_output"] is True
    assert current == {
        "module_status": "partial",
        "reason_code": "optional_backend_unavailable",
        "reason": "Dependency is unavailable.",
        "artifacts": {"routes": 4},
        "legacy_output": False,
    }


def test_invalid_explicit_module_status_is_not_reported_as_success():
    result = normalize_module_outcome({"module_status": "maybe-complete"})
    assert result["module_status"] == "failed"


def test_pipeline_stage_ledger_records_order_and_partial_completeness():
    results = {}
    pipeline = initialize_pipeline(results)
    assert pipeline["flow"] == [
        "discovery", "application_graph", "detection", "correlation", "verification"
    ]

    record_pipeline_stage(results, "discovery", "running")
    record_pipeline_stage(results, "discovery", "completed", {"urls": 12})
    record_pipeline_stage(results, "application_graph", "partial", {"omitted_nodes": 2})
    record_pipeline_stage(results, "detection", "completed", {"modules": 3})

    assert pipeline["stages"]["discovery"]["status"] == "completed"
    assert pipeline["stages"]["application_graph"]["summary"]["omitted_nodes"] == 2
    assert pipeline["status"] == "partial"


def test_evidence_verification_does_not_claim_an_active_retest():
    finding = {
        "name": "Missing security header",
        "severity": "Low",
        "evidence": {
            "url": "https://app.example.test/",
            "header_name": "x-content-type-options",
            "header_value": "",
        },
        "source_modules": ["SecurityHeadersModule"],
    }

    result = verify_finding_evidence(finding)

    assert result["verification_status"] == "evidence_supported"
    assert result["verification_mode"] == "offline_evidence_integrity"
    assert result["active_verification_performed"] is False
    assert result["cross_engine_corroborated"] is False
