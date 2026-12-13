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
    "pending", "running", "completed", "partial", "failed", "skipped", "cancelled",
}
_STAGE_TERMINAL_STATUSES = {"completed", "partial", "failed", "skipped", "cancelled"}
_STAGE_SUCCESS_STATUSES = {"completed", "partial"}
_STAGE_DEPENDENCIES = {
    "discovery": (),
    "application_graph": ("discovery",),
    "detection": ("application_graph",),
    "correlation": ("discovery", "application_graph", "detection"),
    "verification": ("correlation",),
}
_STAGE_DEPENDENCY_ALLOWED_STATUSES = {
    "detection": {
        "application_graph": {"completed", "partial", "failed", "skipped"},
    },
}


class PipelineTransitionError(ValueError):
    """Raised when a pipeline stage attempts an invalid or out-of-order transition."""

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
        stages = current.setdefault("stages", {})
        for name in PIPELINE_STAGES:
            stage = stages.setdefault(name, {})
            stage.setdefault("status", "pending")
            stage.setdefault("started_at", None)
            stage.setdefault("completed_at", None)
            stage.setdefault("summary", {})
        current.setdefault("flow", list(PIPELINE_STAGES))
        current.setdefault("claims", {})
        current["claims"].setdefault("active_verification_performed", False)
        current["claims"].setdefault("evidence_integrity_validation_performed", False)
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


def _recompute_pipeline_status(pipeline: dict) -> str:
    statuses = [
        str(pipeline.get("stages", {}).get(name, {}).get("status") or "pending")
        for name in PIPELINE_STAGES
    ]
    terminal_outcome = str(pipeline.get("terminal_outcome") or "").strip().lower()
    if "failed" in statuses or terminal_outcome == "failed":
        aggregate = "failed"
    elif "cancelled" in statuses or terminal_outcome == "cancelled":
        aggregate = "cancelled"
    elif "running" in statuses:
        aggregate = "running"
    elif terminal_outcome == "partial":
        aggregate = "partial"
    elif all(value == "completed" for value in statuses):
        aggregate = "completed"
    elif any(value in {"partial", "skipped"} for value in statuses):
        aggregate = "partial"
    else:
        aggregate = "pending"
    pipeline["status"] = aggregate
    return aggregate


def record_pipeline_stage(
    results: dict,
    stage: str,
    status: str,
    summary: dict | None = None,
) -> dict:
    """Record a monotonic stage transition and enforce its dependency graph."""
    if stage not in PIPELINE_STAGES:
        raise ValueError(f"Unknown pipeline stage: {stage}")
    normalized_status = str(status or "").strip().lower()
    if normalized_status not in _PIPELINE_STATUSES:
        raise ValueError(f"Invalid pipeline status: {status}")

    pipeline = initialize_pipeline(results)
    stage_data = pipeline["stages"][stage]
    previous_status = str(stage_data.get("status") or "pending")

    if previous_status in _STAGE_TERMINAL_STATUSES:
        if normalized_status != previous_status:
            raise PipelineTransitionError(
                f"Stage {stage} is terminal ({previous_status}) and cannot transition to {normalized_status}."
            )
        if summary is not None:
            stage_data["summary"] = summary if isinstance(summary, dict) else {
                "detail": str(summary)[:240]
            }
        _recompute_pipeline_status(pipeline)
        return pipeline

    if normalized_status in {"running", "completed", "partial"}:
        dependencies = _STAGE_DEPENDENCIES.get(stage, ())
        allowed_by_dependency = _STAGE_DEPENDENCY_ALLOWED_STATUSES.get(stage, {})
        unsatisfied = [
            dependency for dependency in dependencies
            if pipeline["stages"][dependency].get("status") not in (
                allowed_by_dependency.get(dependency, _STAGE_SUCCESS_STATUSES)
            )
        ]
        if unsatisfied:
            raise PipelineTransitionError(
                f"Stage {stage} cannot become {normalized_status}; dependencies are not complete: "
                + ", ".join(unsatisfied)
            )

    now = _timestamp()
    if normalized_status == "running":
        if not stage_data.get("started_at"):
            stage_data["started_at"] = now
    elif normalized_status in _STAGE_TERMINAL_STATUSES:
        if normalized_status != "skipped" and not stage_data.get("started_at"):
            stage_data["started_at"] = now
        stage_data["completed_at"] = now

    stage_data["status"] = normalized_status
    if summary is not None:
        stage_data["summary"] = summary if isinstance(summary, dict) else {
            "detail": str(summary)[:240]
        }
    _recompute_pipeline_status(pipeline)
    return pipeline


def finalize_pipeline(
    results: dict,
    outcome: str,
    reason_code: str = "",
    reason: str = "",
) -> dict:
    """Close every pending/running stage so no finalized report advertises live work."""
    normalized = str(outcome or "").strip().lower()
    if normalized not in {"completed", "partial", "failed", "cancelled"}:
        raise ValueError(f"Invalid terminal pipeline outcome: {outcome}")

    pipeline = initialize_pipeline(results)
    stages = pipeline["stages"]
    has_incomplete_stage = any(
        stages[name].get("status") in {"pending", "running"}
        for name in PIPELINE_STAGES
    )
    if normalized == "completed" and has_incomplete_stage:
        normalized = "partial"

    for name in PIPELINE_STAGES:
        stage_data = stages[name]
        current = str(stage_data.get("status") or "pending")
        if current not in {"pending", "running"}:
            continue
        if current == "running":
            terminal_stage_status = {
                "completed": "partial",
                "partial": "partial",
                "failed": "failed",
                "cancelled": "cancelled",
            }[normalized]
        else:
            terminal_stage_status = "skipped"
        summary = stage_data.get("summary")
        summary = dict(summary) if isinstance(summary, dict) else {}
        if reason_code:
            summary.setdefault("termination_reason_code", str(reason_code)[:96])
        if reason:
            summary.setdefault("termination_reason", str(reason)[:240])
        record_pipeline_stage(results, name, terminal_stage_status, summary)

    pipeline["terminal_outcome"] = normalized
    pipeline["finalized_at"] = _timestamp()
    if reason_code:
        pipeline["termination_reason_code"] = str(reason_code)[:96]
    if reason:
        pipeline["termination_reason"] = str(reason)[:240]
    _recompute_pipeline_status(pipeline)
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
    proofs_by_source = {}
    for item in evidence_refs:
        if not isinstance(item, dict):
            continue
        source = str(item.get("source_module") or "")[:96]
        fingerprint = str(item.get("fingerprint") or "")[:64]
        if not source or not fingerprint or source not in source_modules:
            continue
        proofs_by_source.setdefault(source, set()).add(fingerprint)
    proof_sources = set(proofs_by_source)
    proof_fingerprints = {
        fingerprint for values in proofs_by_source.values() for fingerprint in values
    }
    # A second engine name is not enough: require at least one actual proof
    # sample from each of two engines and a distinct fingerprint across that
    # engine pair. This rejects duplicated wrappers that copy the same evidence.
    independent_engine_pair = any(
        left_fingerprint != right_fingerprint
        for left_source in proofs_by_source
        for right_source in proofs_by_source
        if left_source < right_source
        for left_fingerprint in proofs_by_source[left_source]
        for right_fingerprint in proofs_by_source[right_source]
    )
    independent_engine_proofs = (
        len(proof_sources) >= 2
        and len(proof_fingerprints) >= 2
        and independent_engine_pair
    )
    cross_engine_corroborated = (
        len(source_modules) >= 2
        and independent_observations >= 2
        and independent_engine_proofs
        and evidence_supported
    )
    corroboration_reason = (
        "independent_engine_evidence"
        if cross_engine_corroborated
        else "insufficient_evidence_strength" if not evidence_supported
        else "no_distinct_cross_engine_proof_pair"
        if len(proof_sources) >= 2 and not independent_engine_pair
        else "insufficient_independent_observations" if independent_observations < 2
        else "no_distinct_cross_engine_proof_pair" if not independent_engine_proofs
        else "single_engine"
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
        "corroboration_reason": corroboration_reason,
        "corroboration_basis": {
            "source_modules_with_proof": sorted(proof_sources)[:12],
            "distinct_proof_fingerprints": len(proof_fingerprints),
            "independent_supported_observations": independent_observations,
            "independent_engine_pair_required": True,
        },
        "corroboration_status": (
            "independent_multi_engine"
            if cross_engine_corroborated
            else "unverified_multi_source_claim"
            if len(source_modules) >= 2
            else "single_engine"
        ),
    }
