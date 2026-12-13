"""Shared, backwards-compatible contracts for the scanner execution pipeline.

The contracts deliberately distinguish module execution from security proof:
an engine returning successfully is not a vulnerability verification, and an
evidence-integrity check is not an active re-test of the target.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .finding_quality import assess_evidence

PIPELINE_STAGES = (
    "discovery",
    "application_graph",
    "detection",
    "correlation",
    "verification",
)

_PIPELINE_STATUSES = {
    "pending", "running", "completed", "partial", "failed", "skipped",
}
_MODULE_STATUSES = {
    "completed", "partial", "failed", "skipped", "timed_out",
}


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def initialize_pipeline(results: dict) -> dict:
    """Create a deterministic stage ledger without replacing an existing ledger."""
    if not isinstance(results, dict):
        raise TypeError("Scan results must be a dictionary.")
    current = results.get("pipeline")
    if isinstance(current, dict) and current.get("version") == 1:
        return current

    stages = {
        name: {
            "status": "pending",
            "started_at": None,
            "completed_at": None,
            "summary": {},
        }
        for name in PIPELINE_STAGES
    }
    pipeline = {
        "version": 1,
        "status": "pending",
        "flow": list(PIPELINE_STAGES),
        "stages": stages,
        "claims": {
            "active_verification_performed": False,
            "evidence_integrity_validation_performed": False,
        },
    }
    results["pipeline"] = pipeline
    return pipeline


def record_pipeline_stage(
    results: dict,
    stage: str,
    status: str,
    summary: dict | None = None,
) -> dict:
    """Record a bounded stage transition and recompute the pipeline status."""
    if stage not in PIPELINE_STAGES:
        raise ValueError(f"Unknown pipeline stage: {stage}")
    normalized_status = str(status or "").strip().lower()
    if normalized_status not in _PIPELINE_STATUSES:
        raise ValueError(f"Invalid pipeline status: {status}")

    pipeline = initialize_pipeline(results)
    stage_data = pipeline["stages"][stage]
    previous_status = stage_data.get("status", "pending")

    # Terminal stages cannot silently be moved backwards to running.
    if previous_status in {"completed", "partial", "failed", "skipped"} and normalized_status == "running":
        return pipeline

    if normalized_status == "running" and not stage_data.get("started_at"):
        stage_data["started_at"] = _timestamp()
    if normalized_status in {"completed", "partial", "failed", "skipped"}:
        if not stage_data.get("started_at"):
            stage_data["started_at"] = _timestamp()
        stage_data["completed_at"] = _timestamp()

    stage_data["status"] = normalized_status
    if summary is not None:
        stage_data["summary"] = summary if isinstance(summary, dict) else {
            "detail": str(summary)[:240]
        }

    statuses = [item.get("status", "pending") for item in pipeline["stages"].values()]
    if "failed" in statuses:
        pipeline["status"] = "failed"
    elif any(value in {"partial", "skipped"} for value in statuses):
        pipeline["status"] = "partial"
    elif all(value == "completed" for value in statuses):
        pipeline["status"] = "completed"
    elif "running" in statuses:
        pipeline["status"] = "running"
    else:
        pipeline["status"] = "pending"
    return pipeline


def normalize_module_outcome(outcome: Any) -> dict:
    """Normalize current and legacy module return shapes to one stable contract.

    Legacy modules that return None or another non-dictionary value remain
    compatible and are marked as legacy output. An explicit invalid status is
    treated as a failed contract rather than being reported as completed.
    """
    if not isinstance(outcome, dict):
        return {
            "module_status": "completed",
            "reason_code": "legacy_return_shape",
            "reason": "",
            "artifacts": {},
            "legacy_output": True,
        }

    raw_status = outcome.get("module_status", outcome.get("status", "completed"))
    status = str(raw_status or "completed").strip().lower()
    aliases = {
        "success": "completed",
        "ok": "completed",
        "done": "completed",
        "error": "failed",
        "cancelled": "skipped",
        "canceled": "skipped",
    }
    status = aliases.get(status, status)
    if status not in _MODULE_STATUSES:
        status = "failed"

    artifacts = outcome.get("artifacts", {})
    if not isinstance(artifacts, dict):
        artifacts = {}

    return {
        "module_status": status,
        "reason_code": str(outcome.get("reason_code") or "")[:96],
        "reason": str(outcome.get("reason") or outcome.get("message") or "")[:240],
        "artifacts": artifacts,
        "legacy_output": False,
    }


def verify_finding_evidence(finding: dict) -> dict:
    """Validate evidence structure without sending traffic or confirming exploitability."""
    if not isinstance(finding, dict):
        return {
            "verification_status": "invalid_record",
            "verification_mode": "offline_evidence_integrity",
            "active_verification_performed": False,
            "evidence_level": "empty",
            "evidence_strength": "insufficient",
            "missing_signals": ["finding_record"],
            "source_modules": [],
            "cross_engine_corroborated": False,
        }

    name = str(finding.get("name") or "").strip()
    severity = str(finding.get("severity") or "").strip()
    evidence = finding.get("evidence", {})
    evidence = evidence if isinstance(evidence, dict) else {}
    assessment = assess_evidence(evidence)

    source_values = finding.get("source_modules", [])
    if not isinstance(source_values, (list, tuple, set)):
        source_values = []
    if finding.get("source_module"):
        source_values = list(source_values) + [finding.get("source_module")]
    source_modules = sorted({
        str(item).strip()[:96]
        for item in source_values
        if isinstance(item, str) and item.strip()
    })[:12]

    record_valid = bool(name and severity and isinstance(finding.get("evidence", {}), dict))
    evidence_supported = assessment.get("strength") in {"strong", "moderate"}
    # Distinct engine names alone are not independent proof. Require multiple
    # retained observations and machine-checkable supporting evidence as well.
    independent_observations = max(
        0, int(assessment.get("supporting_observation_count", 0) or 0)
    )
    evidence_refs = finding.get("evidence_refs", [])
    if not isinstance(evidence_refs, list):
        evidence_refs = []
    proof_sources = {
        str(item.get("source_module") or "")[:96]
        for item in evidence_refs
        if isinstance(item, dict)
        and item.get("source_module")
        and item.get("fingerprint")
    }
    proof_fingerprints = {
        str(item.get("fingerprint") or "")[:64]
        for item in evidence_refs
        if isinstance(item, dict)
        and item.get("source_module")
        and item.get("fingerprint")
    }
    independent_engine_proofs = (
        len(proof_sources.intersection(source_modules)) >= 2
        and len(proof_fingerprints) >= 2
    )
    cross_engine_corroborated = (
        len(source_modules) >= 2
        and independent_observations >= 2
        and independent_engine_proofs
        and evidence_supported
    )
    verification_status = (
        "invalid_record" if not record_valid
        else "evidence_supported" if evidence_supported
        else "manual_review_required"
    )
    return {
        "verification_status": verification_status,
        "verification_mode": "offline_evidence_integrity",
        "active_verification_performed": False,
        "evidence_level": str(assessment.get("level") or "empty")[:40],
        "evidence_strength": str(assessment.get("strength") or "insufficient")[:24],
        "confidence_cap": assessment.get("confidence_cap", 0.45),
        "missing_signals": list(assessment.get("missing") or [])[:8],
        "observation_count": max(0, int(assessment.get("observation_count", 0) or 0)),
        "source_modules": source_modules,
        "source_engine_count": len(source_modules),
        "independent_observation_count": independent_observations,
        "independent_engine_proof_count": len(proof_sources),
        "distinct_evidence_fingerprint_count": len(proof_fingerprints),
        "cross_engine_corroborated": cross_engine_corroborated,
        "corroboration_status": (
            "independent_multi_engine"
            if cross_engine_corroborated
            else "unverified_multi_source_claim"
            if len(source_modules) >= 2
            else "single_engine"
        ),
    }
