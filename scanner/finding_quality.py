"""Evidence-aware finding quality normalization.

This module intentionally separates a module's confidence claim from the
strength of the evidence it supplied. It never upgrades a finding based on
its title, and it never treats prose such as "proof of concept" as proof.
"""
from __future__ import annotations

import math
from typing import Any


DEFAULT_CONFIDENCE = 0.55

_CONFIDENCE_LEVELS = {
    "certain": 0.95,
    "confirmed": 0.95,
    "high": 0.85,
    "medium": 0.55,
    "low": 0.35,
    "info": 0.30,
    "informational": 0.30,
}

# Evidence classes are based on machine-checkable fields, not finding names.
_EVIDENCE_CLASSES = {
    "out_of_band_confirmed": {
        "rank": 9, "strength": "strong", "confidence_cap": 0.99,
    },
    "cross_origin_matrix": {
        "rank": 8, "strength": "strong", "confidence_cap": 0.92,
    },
    "differential_response": {
        "rank": 7, "strength": "strong", "confidence_cap": 0.93,
    },
    "response_verified": {
        "rank": 6, "strength": "strong", "confidence_cap": 0.90,
    },
    "static_data_flow": {
        "rank": 5, "strength": "moderate", "confidence_cap": 0.80,
    },
    "configuration_observed": {
        "rank": 4, "strength": "moderate", "confidence_cap": 0.82,
    },
    "structured_observation": {
        "rank": 3, "strength": "moderate", "confidence_cap": 0.82,
    },
    "location_only": {
        "rank": 2, "strength": "limited", "confidence_cap": 0.60,
    },
    "unstructured": {
        "rank": 1, "strength": "limited", "confidence_cap": 0.50,
    },
    "empty": {
        "rank": 0, "strength": "insufficient", "confidence_cap": 0.45,
    },
}

_LOCATION_KEYS = (
    "url", "vulnerable_url", "source_url", "checked_url", "endpoint",
    "request_url", "original_url",
)
_PAYLOAD_KEYS = (
    "payload_sent", "injected_value", "probe_value", "test_payload",
    "request_payload",
)
_RESPONSE_KEYS = (
    "status_code", "response_status", "response_excerpt", "response_marker",
    "response_hash", "response_time_ms", "measured_latency", "location_header",
    "error_signature", "reflected", "returned_content", "exposed_reference",
)
_BASELINE_KEYS = (
    "baseline", "baseline_status", "baseline_status_code", "baseline_length",
    "baseline_len", "baseline_latency", "baseline_latency_ms",
    "normal_latency", "normal_latency_ms", "baseline_response",
)
_PROBE_RESULT_KEYS = (
    "probe", "probe_status", "probe_status_code", "probe_length",
    "probe_latency", "probe_latency_ms", "test_status", "test_response",
    "comparison", "difference", "similarity", "time_difference",
)
_CONFIGURATION_KEYS = (
    "header_value", "header_name", "cookie_name", "cookie_flags",
    "policy", "tls_version", "certificate", "security_header",
    "missing_headers", "flags", "domain",
)
_STRUCTURED_KEYS = (
    "surfaces", "surface_counts", "issuer", "source_count",
    "embedded_source_count", "git_metadata", "api_documentation",
    "identity_metadata",
)


def normalize_confidence(value: Any) -> tuple[float, str]:
    """Return a bounded module confidence and a transparent provenance label."""
    if value is None:
        return DEFAULT_CONFIDENCE, "engine_default"
    if isinstance(value, bool):
        return DEFAULT_CONFIDENCE, "invalid_module_value"

    if isinstance(value, str):
        label = value.strip().casefold()
        if label in _CONFIDENCE_LEVELS:
            return _CONFIDENCE_LEVELS[label], "module_label"

    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_CONFIDENCE, "invalid_module_value"

    if not math.isfinite(numeric) or not 0.0 <= numeric <= 1.0:
        return DEFAULT_CONFIDENCE, "invalid_module_value"
    return numeric, "module_numeric"


def _present(evidence: dict, keys: tuple[str, ...]) -> list[str]:
    return [
        key for key in keys
        if key in evidence and evidence[key] is not None and evidence[key] != ""
    ]


def _classify_one(evidence: dict) -> tuple[str, list[str]]:
    if not evidence:
        return "empty", []

    probes = evidence.get("probes")
    if isinstance(probes, list) and len(probes) >= 2:
        valid_origins = [
            item for item in probes
            if isinstance(item, dict)
            and item.get("origin")
            and "allow_origin" in item
            and "allow_credentials" in item
        ]
        if len(valid_origins) >= 2:
            return "cross_origin_matrix", ["probes.origin", "probes.allow_origin",
                                           "probes.allow_credentials"]

    interaction_id = evidence.get("interaction_id") or evidence.get("oob_interaction_id")
    interaction_confirmed = any(
        evidence.get(key) is True
        for key in ("interaction_confirmed", "oob_confirmed", "interaction_received")
    )
    if interaction_id and interaction_confirmed:
        return "out_of_band_confirmed", ["interaction_id", "interaction_confirmed"]

    baseline = _present(evidence, _BASELINE_KEYS)
    probe_result = _present(evidence, _PROBE_RESULT_KEYS)
    if baseline and probe_result:
        return "differential_response", baseline + probe_result

    payload = _present(evidence, _PAYLOAD_KEYS)
    response = _present(evidence, _RESPONSE_KEYS)
    if payload and response:
        return "response_verified", payload + response

    has_source = bool(evidence.get("source"))
    has_sink = bool(evidence.get("sink"))
    has_code = bool(
        evidence.get("snippet") or evidence.get("code_reference")
    )
    if has_source and has_sink and has_code:
        return "static_data_flow", ["source", "sink",
                                    "snippet" if evidence.get("snippet") else "code_reference"]

    configuration = _present(evidence, _CONFIGURATION_KEYS)
    if configuration:
        return "configuration_observed", configuration

    structured = _present(evidence, _STRUCTURED_KEYS)
    if structured:
        return "structured_observation", structured

    location = _present(evidence, _LOCATION_KEYS)
    if location:
        return "location_only", location

    return "unstructured", sorted(str(key) for key in evidence.keys())[:20]


def assess_evidence(evidence: dict) -> dict:
    """Classify primary and corroborating observations without inventing proof."""
    primary = {
        key: value for key, value in evidence.items()
        if key != "corroborating_observations"
    }
    observations = [primary]
    extra = evidence.get("corroborating_observations", [])
    if isinstance(extra, list):
        observations.extend(
            item for item in extra if isinstance(item, dict)
        )

    classified = [
        _classify_one(item) for item in observations
    ]
    best_index = max(
        range(len(classified)),
        key=lambda index: _EVIDENCE_CLASSES[classified[index][0]]["rank"],
    )
    best_class, signals = classified[best_index]
    metadata = _EVIDENCE_CLASSES[best_class]
    location_present = any(_present(item, _LOCATION_KEYS) for item in observations)
    payload_present = any(_present(item, _PAYLOAD_KEYS) for item in observations)
    response_present = any(_present(item, _RESPONSE_KEYS) for item in observations)
    baseline_present = any(
        _present(item, _BASELINE_KEYS) and _present(item, _PROBE_RESULT_KEYS)
        for item in observations
    )

    missing = []
    if not location_present:
        missing.append("target_location")
    if not payload_present and best_class not in {
        "configuration_observed", "structured_observation", "cross_origin_matrix",
        "out_of_band_confirmed",
    }:
        missing.append("test_input_or_configuration")
    if not response_present and best_class not in {
        "static_data_flow", "configuration_observed", "structured_observation",
        "cross_origin_matrix", "out_of_band_confirmed",
    }:
        missing.append("response_or_static_trace")

    return {
        "level": best_class,
        "strength": metadata["strength"],
        "confidence_cap": metadata["confidence_cap"],
        "signals": signals[:12],
        "missing": missing,
        "observation_count": len(observations),
        "corroborated": len(observations) > 1,
    }


def merge_observation(existing: dict, incoming: dict, max_observations: int = 5) -> dict:
    """Preserve distinct proof samples on one finding without duplicating risk."""
    primary = {
        key: value for key, value in existing.items()
        if key != "corroborating_observations"
    }
    candidate = {
        key: value for key, value in incoming.items()
        if key != "corroborating_observations"
    }
    observations = existing.get("corroborating_observations", [])
    if not isinstance(observations, list):
        observations = []
    observations = [
        item for item in observations if isinstance(item, dict)
    ]

    if candidate != primary and candidate not in observations and len(observations) < max_observations:
        observations.append(candidate)

    merged = dict(primary)
    if observations:
        merged["corroborating_observations"] = observations
    return merged
