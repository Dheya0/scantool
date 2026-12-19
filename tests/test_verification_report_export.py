"""Report export must expose verification outcomes without raw probe material."""

from scanner.main_routes import _safe_export_finding, _safe_export_pipeline


def test_safe_finding_export_preserves_active_verification_state_and_provenance():
    finding = {
        "name": "Potential Boolean SQL Injection",
        "severity": "Medium",
        "verification": {
            "verification_status": "verified",
            "evidence_integrity_status": "evidence_supported",
            "verification_mode": "active_read_only_retest",
            "active_verification_performed": True,
            "original_request_reference": "REQ-" + "a" * 24,
            "original_request_locator": "https://app.example.test/private/account/42",
            "verification_reused": False,
            "reason_code": "repeatable_boolean_response_split",
            "reason": "A stable differential response was reproduced.",
            "comparison": {
                "baseline_to_true_similarity": 1.0,
                "baseline_to_false_similarity": 0.2,
                "true_to_false_similarity": 0.2,
                "true_branch_repeatability": 1.0,
                "false_branch_repeatability": 1.0,
            },
            "attempts": [{
                "probe_kind": "true_branch",
                "request_reference": "VRQ-" + "b" * 24,
                "endpoint_locator": "https://app.example.test/private/account/42?session_token=secret",
                "parameter": "q",
                "value_sha256": "c" * 64,
                "request_status": "response_received",
                "recorded_at": "2026-12-14T00:00:00+00:00",
                "response_status": 200,
                "response_reference": {
                    "id": "RSP-" + "d" * 24,
                    "fingerprint": "e" * 64,
                },
            }],
        },
    }

    exported = _safe_export_finding(finding)
    verification = exported["verification"]

    assert verification["verification_status"] == "verified"
    assert verification["evidence_integrity_status"] == "evidence_supported"
    assert verification["active_verification_performed"] is True
    assert verification["original_request_reference"] == "REQ-" + "a" * 24
    assert verification["attempts"][0]["request_reference"] == "VRQ-" + "b" * 24
    assert verification["attempts"][0]["response_reference"]["id"] == "RSP-" + "d" * 24
    assert verification["comparison"]["baseline_to_true_similarity"] == 1.0

    serialized = str(exported)
    assert "session_token" not in serialized
    assert "private/account/42" not in serialized
    assert "endpoint_locator" not in serialized
    assert "value_sha256" in serialized


def test_safe_export_never_coerces_string_flags_into_verification_claims():
    finding = {
        "name": "SQL Injection candidate",
        "source_modules": ["SQLInjectionModule", "APIContractSecurityModule"],
        "verification": {
            "verification_status": "verified",
            "verification_mode": "offline_evidence_integrity",
            "active_verification_performed": "false",
            "verification_reused": "false",
            "cross_engine_corroborated": "false",
        },
    }

    exported = _safe_export_finding(finding)
    verification = exported["verification"]

    assert verification["active_verification_performed"] is False
    assert verification["verification_reused"] is False
    # Explicit malformed values must not fall back to inference from two sources.
    assert verification["cross_engine_corroborated"] is False


def test_pipeline_export_accepts_only_real_boolean_claims():
    pipeline = {
        "status": "completed",
        "terminal_outcome": "completed",
        "stages": {},
        "claims": {
            "active_verification_performed": "false",
            "evidence_integrity_validation_performed": "true",
        },
    }

    exported = _safe_export_pipeline(pipeline)

    assert exported["claims"] == {
        "active_verification_performed": False,
        "evidence_integrity_validation_performed": False,
    }


def test_safe_pipeline_export_keeps_active_verification_summary_counts():
    pipeline = {
        "version": 1,
        "status": "completed",
        "terminal_outcome": "completed",
        "flow": ["discovery", "application_graph", "detection", "correlation", "verification"],
        "stages": {
            "verification": {
                "status": "completed",
                "summary": {
                    "candidate": 2,
                    "verified": 3,
                    "rejected": 1,
                    "inconclusive": 2,
                    "not_tested": 4,
                    "verification_reused_count": 1,
                    "requests_sent": 15,
                    "requests_blocked": 2,
                    "active_verification_performed": True,
                    "verification_mode": "active_read_only_retest_with_evidence_integrity",
                },
            },
        },
        "claims": {
            "active_verification_performed": True,
            "evidence_integrity_validation_performed": True,
        },
    }

    exported = _safe_export_pipeline(pipeline)
    summary = exported["stages"]["verification"]["summary"]

    assert summary["verified"] == 3
    assert summary["rejected"] == 1
    assert summary["candidate"] == 2
    assert summary["verification_reused_count"] == 1
    assert summary["requests_sent"] == 15
    assert summary["active_verification_performed"] is True
