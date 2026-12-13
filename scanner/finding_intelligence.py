"""Stable finding identity and evidence-reference helpers.

Finding identity is separate from the display title emitted by a detection engine.
Only sanitized endpoint/method/input metadata participates in deduplication; raw
request values and response bodies are never written into identity records.
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit


_IDENTITY_VERSION = 2
_URL_KEYS = (
    "url", "vulnerable_url", "endpoint_url", "request_url",
    "checked_url", "original_url",
)
_SOURCE_URL_KEYS = ("source_url", "script_url", "resource_url")
_METHOD_KEYS = ("method", "http_method", "request_method", "observed_method")
_PARAMETER_KEYS = ("parameter", "param", "input_name", "field_name", "input_parameter")
_LOCATION_KEYS = ("input_location", "parameter_location", "in", "location")
_GENERIC_NAME_WORDS = {
    "finding", "vulnerability", "vulnerable", "potential", "possible",
    "detected", "confirmed", "issue", "security", "weakness",
}
_NAME_ALIASES = {
    "sqli": "sql injection",
    "sql injection": "sql injection",
    "xss": "cross site scripting",
    "cross site scripting": "cross site scripting",
    "ssrf": "server side request forgery",
    "xxe": "xml external entity",
    "ssti": "server side template injection",
    "lfi": "local file inclusion",
    "rfi": "remote file inclusion",
}


def _digest(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8", "replace")
    return hashlib.sha256(encoded).hexdigest()


def _first(mapping: dict, keys: tuple[str, ...], default: str = "") -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return default


def canonicalize_locator(value: object) -> str:
    """Return an origin/path locator without credentials, query values, or fragments."""
    if not isinstance(value, str) or not value or len(value) > 4096:
        return ""
    try:
        parsed = urlsplit(value.strip())
        scheme = (parsed.scheme or "").casefold()
        host = (parsed.hostname or "").encode("idna").decode("ascii").casefold().rstrip(".")
        if scheme not in {"http", "https"} or not host:
            return ""
        port = parsed.port
    except (TypeError, ValueError, UnicodeError):
        return ""
    if port == (443 if scheme == "https" else 80):
        port = None
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        return ""
    return f"{scheme}://{authority}{path[:2048]}"


def _canonical_weakness(name: str, cwe: object, evidence: dict) -> str:
    raw_cwe = str(cwe or evidence.get("cwe") or "").strip()
    match = re.search(r"(?i)\bCWE\s*[-_: ]?\s*0*(\d+)\b", raw_cwe)
    if match:
        return f"CWE-{int(match.group(1))}"
    if raw_cwe.isdecimal():
        return f"CWE-{int(raw_cwe)}"

    category = _first(evidence, ("finding_type", "vulnerability_type", "category", "weakness"))
    raw_name = category or name
    tokens = re.findall(r"[a-z0-9]+", raw_name.casefold())
    tokens = [token for token in tokens if token not in _GENERIC_NAME_WORDS]
    token_set = set(tokens)
    # Alias families bridge common engine naming differences when no CWE is
    # supplied. CWE remains authoritative whenever it is present.
    if "xss" in token_set or {"cross", "site", "scripting"}.issubset(token_set):
        return "cross site scripting"
    if "sqli" in token_set or {"sql", "injection"}.issubset(token_set):
        return "sql injection"
    if "ssrf" in token_set or {"server", "side", "request", "forgery"}.issubset(token_set):
        return "server side request forgery"
    if "xxe" in token_set or {"xml", "external", "entity"}.issubset(token_set):
        return "xml external entity"
    if "ssti" in token_set or {"server", "side", "template", "injection"}.issubset(token_set):
        return "server side template injection"
    normalized = " ".join(tokens)[:160] or "unclassified"
    return _NAME_ALIASES.get(normalized, normalized)


def _identity_components(name: str, cwe: object, evidence: dict, source_module: str = "") -> dict:
    evidence = evidence if isinstance(evidence, dict) else {}
    nested_request = evidence.get("request", {})
    nested_request = nested_request if isinstance(nested_request, dict) else {}
    nested_input = evidence.get("input", {})
    nested_input = nested_input if isinstance(nested_input, dict) else {}

    request_locator = ""
    for key in _URL_KEYS:
        request_locator = canonicalize_locator(evidence.get(key))
        if request_locator:
            break
    if not request_locator:
        request_locator = canonicalize_locator(
            _first(nested_request, _URL_KEYS)
        )
    source_locator = ""
    for key in _SOURCE_URL_KEYS:
        source_locator = canonicalize_locator(evidence.get(key))
        if source_locator:
            break
    locator = request_locator or source_locator
    if not locator:
        locator = str(
            evidence.get("asset_locator")
            or evidence.get("asset_key")
            or evidence.get("application_asset_key")
            or ""
        ).strip()[:2048]

    method = _first(evidence, _METHOD_KEYS) or _first(nested_request, _METHOD_KEYS) or "ANY"
    method = method.upper()[:12]
    if not re.fullmatch(r"[A-Z]{1,12}", method):
        method = "ANY"

    parameter = (
        _first(evidence, _PARAMETER_KEYS)
        or _first(nested_input, _PARAMETER_KEYS)
    )[:200]
    location = (
        _first(evidence, _LOCATION_KEYS)
        or _first(nested_input, _LOCATION_KEYS)
    ).casefold()[:24]
    weakness = _canonical_weakness(name, cwe, evidence)

    # Unlocated observations from different engines are intentionally kept apart:
    # merging them would claim that they refer to one asset without proof.
    origin = ""
    if not locator:
        origin = str(source_module or "unknown-source")[:96]
    return {
        "version": _IDENTITY_VERSION,
        "locator": locator,
        "request_locator": request_locator,
        "source_locator": source_locator,
        "weakness": weakness,
        "method": method,
        "input_location": location,
        "parameter": parameter,
        "unlocated_source": origin,
    }


def _evidence_fingerprint(evidence: dict) -> str:
    """Fingerprint proof shape and safe response metadata, never raw submitted values."""
    keys = (
        "url", "vulnerable_url", "endpoint_url", "request_url", "checked_url",
        "method", "http_method", "request_method", "parameter", "input_location",
        "status_code", "response_status", "response_hash", "body_hash",
        "response_marker_type", "reflected", "error_signature_type", "source",
        "sink", "code_reference", "line", "header_name", "key_type",
        "interaction_confirmed", "oob_confirmed",
    )
    shape = {}
    for key in keys:
        if key not in evidence:
            continue
        value = evidence.get(key)
        if isinstance(value, (str, int, float, bool)) and value is not None:
            if key in {"response_hash", "body_hash"}:
                shape[key] = str(value)[:128]
            elif key in {
                "source", "sink", "code_reference", "header_name", "key_type"
            }:
                shape[key] = str(value)[:120]
            else:
                shape[key] = _digest(value)
    # Fingerprints must distinguish actual independent proof samples without
    # retaining payloads, response markers, or potentially sensitive snippets.
    for key in (
        "payload_sent", "injected_value", "probe_value", "test_payload",
        "response_marker", "reflection_marker", "error_signature",
        "returned_content", "exposed_reference", "execution_marker",
        "command_output_marker", "snippet",
    ):
        value = evidence.get(key)
        if isinstance(value, (str, int, float, bool)) and value not in (None, ""):
            shape[f"{key}_digest"] = _digest(value)
    return _digest(shape)


def build_finding_identity(
    name: object,
    cwe: object,
    evidence: object,
    source_module: object = None,
) -> dict:
    """Build deterministic, non-secret identity and trace references for a finding."""
    finding_name = str(name or "Unclassified finding").strip()[:200]
    evidence_dict = evidence if isinstance(evidence, dict) else {}
    source = str(source_module or "")[:96]
    components = _identity_components(finding_name, cwe, evidence_dict, source)
    identity_key = _digest(components)
    finding_id = "FND-" + identity_key[:24]
    request_reference = _digest({
        "locator": components["request_locator"],
        "method": components["method"],
        "input_location": components["input_location"],
        "parameter": components["parameter"],
    }) if components["request_locator"] else None
    return {
        "identity_version": _IDENTITY_VERSION,
        "identity_key": identity_key,
        "finding_id": finding_id,
        "identity_components": components,
        "asset_locator": components["locator"][:2048],
        "request_locator": components["request_locator"][:2048],
        "source_locator": components["source_locator"][:2048],
        "request_reference": "REQ-" + request_reference[:24] if request_reference else None,
        "request_method": components["method"] if request_reference else None,
        "parameter": components["parameter"],
        "input_location": components["input_location"],
        "evidence_fingerprint": _evidence_fingerprint(evidence_dict),
    }


def same_finding_identity(left: dict, right: dict) -> bool:
    """Compare stable identity keys; tolerate malformed legacy finding records."""
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    left_key = str(left.get("identity_key") or "")
    right_key = str(right.get("identity_key") or "")
    return bool(left_key and right_key and left_key == right_key)


def build_response_reference(evidence: object) -> dict | None:
    """Create a response pointer from safe metadata and hashes, never response bodies."""
    if not isinstance(evidence, dict):
        return None

    material = {}
    status_value = next((
        evidence.get(key) for key in ("response_status", "status_code", "http_status")
        if evidence.get(key) is not None
    ), None)
    try:
        status_code = int(status_value) if status_value is not None else None
    except (TypeError, ValueError, OverflowError):
        status_code = None
    if status_code is not None and 100 <= status_code <= 599:
        material["status_code"] = status_code
    else:
        status_code = None

    content_type = str(
        evidence.get("response_content_type")
        or evidence.get("content_type")
        or ""
    ).strip().casefold()[:128]
    if content_type:
        material["content_type"] = content_type

    for key in ("response_hash", "body_hash", "response_fingerprint"):
        value = evidence.get(key)
        if isinstance(value, str) and value.strip():
            material[key] = value.strip()[:128]
            break

    header_name = str(evidence.get("header_name") or "").strip().casefold()[:128]
    if header_name:
        material["header_name"] = header_name
        # Header values can contain secrets; retain only their digest.
        header_value = evidence.get("header_value")
        if isinstance(header_value, (str, int, float, bool)):
            material["header_value_digest"] = _digest(header_value)

    marker_type = str(
        evidence.get("response_marker_type") or evidence.get("error_signature_type") or ""
    ).strip().casefold()[:96]
    if marker_type:
        material["marker_type"] = marker_type

    if not material:
        return None

    fingerprint = _digest(material)
    return {
        "id": "RSP-" + fingerprint[:24],
        "fingerprint": fingerprint,
        "status_code": status_code,
        "content_type": content_type or None,
    }


def build_evidence_reference(
    finding_id: str,
    source_module: object,
    evidence_fingerprint: str,
    observed_at: str,
    *,
    source_stage: object = None,
    request_reference: object = None,
    response_reference: object = None,
    asset_locator: object = None,
    location: object = None,
) -> dict:
    """Return a stable pointer to one observation without embedding its content."""
    source = str(source_module or "unknown-engine")[:96]
    fingerprint = str(evidence_fingerprint or "")[:64]
    reference_id = "EVD-" + _digest({
        "finding_id": str(finding_id or "")[:40],
        "source_module": source,
        "evidence_fingerprint": fingerprint,
        "observed_at": str(observed_at or "")[:40],
    })[:24]
    response_id = (
        str(response_reference.get("id") or "")[:40]
        if isinstance(response_reference, dict) else ""
    )
    safe_location = location if isinstance(location, dict) else {}
    return {
        "id": reference_id,
        "source_module": source,
        "source_stage": str(source_stage or "")[:32] or None,
        "fingerprint": fingerprint,
        "observed_at": str(observed_at or "")[:40],
        "request_reference": str(request_reference or "")[:40] or None,
        "response_reference": response_id or None,
        "asset_locator": canonicalize_locator(asset_locator) if asset_locator else "",
        "location": {
            key: value
            for key, value in safe_location.items()
            if key in {
                "endpoint_locator", "source_locator", "method",
                "parameter", "input_location", "code_reference",
                "line", "dom_path",
            }
        },
    }



def classify_finding_lifecycle(finding: object) -> str:
    """Classify a canonical finding without conflating discovery with proof.

    "verified" means the detector evidence passed the scanner's offline
    evidence-integrity gate. It does not mean an additional active exploit
    verification request was sent.
    """
    if not isinstance(finding, dict):
        return "candidate"

    origins = finding.get("observation_origins", [])
    origins = origins if isinstance(origins, list) else []
    origin_kinds = {
        str(item.get("origin") or "").strip()
        for item in origins if isinstance(item, dict)
    }
    stage = str(finding.get("origin_stage") or "").strip().casefold()
    detection_present = (
        "detection_engine" in origin_kinds
        or stage in {"detection", "discovery_and_detection"}
        or str(finding.get("detection_origin") or "").startswith("detection_engine")
    )
    discovery_present = (
        "passive_discovery_observation" in origin_kinds
        or stage == "discovery"
        or finding.get("detection_origin") == "passive_discovery_observation"
    )

    if discovery_present and not detection_present:
        return "discovery_observation"

    verification = finding.get("verification", {})
    verification = verification if isinstance(verification, dict) else {}
    if (
        detection_present
        and verification.get("verification_status") == "evidence_supported"
        and verification.get("active_verification_performed") is False
    ):
        return "verified"

    return "candidate"


def rebuild_finding_collections(results: dict) -> dict:
    """Rebuild the distinct observation/candidate/evidence-supported views.

    The legacy vulnerabilities list remains canonical so existing report,
    API, and persistence consumers keep their existing contract.
    """
    if not isinstance(results, dict):
        return {
            "discovery_observations": 0,
            "candidate_findings": 0,
            "verified_findings": 0,
        }

    findings = results.get("vulnerabilities", [])
    findings = findings if isinstance(findings, list) else []
    observations = []
    candidates = []
    verified = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        state = classify_finding_lifecycle(finding)
        finding["finding_state"] = state
        if state == "discovery_observation":
            finding["finding_state_detail"] = (
                "Passive discovery observation; not a verified vulnerability."
            )
            observations.append(finding)
        elif state == "verified":
            finding["finding_state_detail"] = (
                "Detection evidence passed offline integrity assessment; "
                "no additional active verification request was performed."
            )
            verified.append(finding)
        else:
            finding["finding_state_detail"] = (
                "Candidate finding awaiting sufficient evidence or manual review."
            )
            candidates.append(finding)

    results["discovery_observations"] = observations
    results["candidate_findings"] = candidates
    results["verified_findings"] = verified
    summary = {
        "discovery_observations": len(observations),
        "candidate_findings": len(candidates),
        "verified_findings": len(verified),
        "total_canonical_findings": len([
            item for item in findings if isinstance(item, dict)
        ]),
        "verified_semantics": "offline_evidence_supported_not_active_exploit_validation",
    }
    results["finding_intelligence_summary"] = summary
    return summary
