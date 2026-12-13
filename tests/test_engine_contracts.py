"""Tests for the unified module and pipeline contracts."""

from scanner.engine_contracts import (
    PipelineTransitionError,
    finalize_pipeline,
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



def test_distinct_engine_names_without_independent_evidence_are_not_corroboration():
    finding = {
        "name": "Possible injection",
        "severity": "High",
        "evidence": {
            "url": "https://app.example.test/search",
            "parameter": "q",
            "payload_sent": "probe",
            "status_code": 200,
        },
        "source_modules": ["EngineA", "EngineB"],
    }

    result = verify_finding_evidence(finding)
    assert result["source_engine_count"] == 2
    assert result["independent_observation_count"] == 0
    assert result["cross_engine_corroborated"] is False
    assert result["corroboration_status"] == "unverified_multi_source_claim"


def test_cross_engine_corroboration_requires_distinct_supported_observations():
    finding = {
        "name": "Reflected input",
        "severity": "High",
        "evidence": {
            "url": "https://app.example.test/search",
            "parameter": "q",
            "payload_sent": "probe-one",
            "response_marker": "marker-one",
            "reflected": True,
            "corroborating_observations": [{
                "url": "https://app.example.test/search",
                "parameter": "q",
                "payload_sent": "probe-two",
                "response_marker": "marker-two",
                "reflected": True,
            }],
        },
        "source_modules": ["EngineA", "EngineB"],
        "evidence_refs": [
            {"source_module": "EngineA", "fingerprint": "a" * 64},
            {"source_module": "EngineB", "fingerprint": "b" * 64},
        ],
    }

    result = verify_finding_evidence(finding)
    assert result["evidence_strength"] == "strong"
    assert result["independent_observation_count"] == 2
    assert result["independent_engine_proof_count"] == 2
    assert result["cross_engine_corroborated"] is True
    assert result["corroboration_status"] == "independent_multi_engine"



def test_empty_secondary_observation_does_not_count_as_independent_proof():
    finding = {
        "name": "Reflected input",
        "severity": "High",
        "evidence": {
            "url": "https://app.example.test/search",
            "parameter": "q",
            "payload_sent": "probe",
            "response_marker": "marker",
            "reflected": True,
            "corroborating_observations": [{}],
        },
        "source_modules": ["EngineA", "EngineB"],
        "evidence_refs": [
            {"source_module": "EngineA", "fingerprint": "a" * 64},
            {"source_module": "EngineB", "fingerprint": "b" * 64},
        ],
    }

    result = verify_finding_evidence(finding)
    assert result["evidence_strength"] == "strong"
    assert result["independent_observation_count"] == 1
    assert result["cross_engine_corroborated"] is False


def test_same_proof_fingerprint_from_two_engines_is_not_independent_corroboration():
    finding = {
        "name": "Reflected input",
        "severity": "High",
        "evidence": {
            "url": "https://app.example.test/search",
            "parameter": "q",
            "payload_sent": "probe-one",
            "response_marker": "marker-one",
            "reflected": True,
            "corroborating_observations": [{
                "url": "https://app.example.test/search",
                "parameter": "q",
                "payload_sent": "probe-two",
                "response_marker": "marker-two",
                "reflected": True,
            }],
        },
        "source_modules": ["EngineA", "EngineB"],
        "evidence_refs": [
            {"source_module": "EngineA", "fingerprint": "a" * 64},
            {"source_module": "EngineB", "fingerprint": "a" * 64},
        ],
    }

    result = verify_finding_evidence(finding)
    assert result["independent_observation_count"] == 2
    assert result["independent_engine_proof_count"] == 2
    assert result["distinct_evidence_fingerprint_count"] == 1
    assert result["cross_engine_corroborated"] is False


def test_pipeline_rejects_out_of_order_correlation_and_verification():
    results = {}
    record_pipeline_stage(results, "discovery", "running")

    try:
        record_pipeline_stage(results, "correlation", "running")
    except PipelineTransitionError as exc:
        assert "discovery" in str(exc)
        assert "application_graph" in str(exc)
        assert "detection" in str(exc)
    else:
        raise AssertionError("Correlation must wait for all upstream stages.")

    record_pipeline_stage(results, "discovery", "completed")
    record_pipeline_stage(results, "application_graph", "completed")
    record_pipeline_stage(results, "detection", "completed")
    record_pipeline_stage(results, "correlation", "completed")
    record_pipeline_stage(results, "verification", "running")


def test_pipeline_terminal_stages_cannot_be_reopened_or_rewritten():
    results = {}
    record_pipeline_stage(results, "discovery", "completed")

    try:
        record_pipeline_stage(results, "discovery", "running")
    except PipelineTransitionError:
        pass
    else:
        raise AssertionError("A completed stage must remain terminal.")


def test_pipeline_finalization_closes_running_and_pending_stages_as_cancelled():
    results = {}
    record_pipeline_stage(results, "discovery", "running")

    pipeline = finalize_pipeline(
        results,
        "cancelled",
        reason_code="operator_cancelled",
        reason="Cancellation requested by the operator.",
    )

    statuses = [pipeline["stages"][name]["status"] for name in pipeline["flow"]]
    assert statuses == ["cancelled", "skipped", "skipped", "skipped", "skipped"]
    assert pipeline["status"] == "cancelled"
    assert pipeline["terminal_outcome"] == "cancelled"
    assert all(value not in {"pending", "running"} for value in statuses)


def test_pipeline_cannot_finalize_as_completed_with_pending_stages():
    pipeline = finalize_pipeline({}, "completed")

    assert pipeline["terminal_outcome"] == "partial"
    assert pipeline["status"] == "partial"
    assert all(
        pipeline["stages"][name]["status"] == "skipped"
        for name in pipeline["flow"]
    )
