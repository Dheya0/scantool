"""Contract-driven API security assessment for bounded, in-scope read-only operations.

The engine treats OpenAPI as a test oracle, not as permission to mutate resources.
Only GET operations without unresolved path placeholders are probed automatically.
Cross-account BOLA checks require two distinct configured sessions, an explicit
operator flag, and an exact synthetic-resource fixture with an owner marker.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from datetime import date, datetime, time
from urllib.parse import urlsplit

from ..base_module import ScannerModule, got_response
from ..safe_assessment import (
    is_critical_route_active_test_allowed,
    is_stateful_request_target,
)

MAX_OPERATIONS = 60
MAX_REQUESTS = 150
MAX_BODY_BYTES = 64 * 1024
MAX_QUERY_PARAMETERS = 12
MAX_SCHEMA_DEPTH = 6
MAX_VIOLATIONS = 12

_SENSITIVE_NAME = re.compile(
    r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|"
    r"api[_-]?key|csrf|xsrf|email|phone|address|ssn|otp|signature|private[_-]?key)"
)
_PRIVILEGED_PROPERTY = re.compile(
    r"(?i)(^|[_.-])(role|isadmin|admin|ownerid|tenantid|permissions?|balance|"
    r"verified|isverified|accountstatus|privilege|groups?)(?:$|[_.-])"
)
_TYPE_PROBES = {
    "integer": "__ESSCAN_INVALID_INTEGER__",
    "number": "__ESSCAN_INVALID_NUMBER__",
    "boolean": "__ESSCAN_INVALID_BOOLEAN__",
}


def _sha256(value: object) -> str:
    return hashlib.sha256(
        str(value or "").encode("utf-8", "replace")
    ).hexdigest()


def _is_success(status: object) -> bool:
    try:
        code = int(status)
    except (TypeError, ValueError, OverflowError):
        return False
    return 200 <= code < 300


def _matches_status(status: int, contract_codes) -> bool:
    for raw in contract_codes:
        code = str(raw or "").strip().upper()
        if code == "DEFAULT" or code == str(status):
            return True
        if re.fullmatch(r"[1-5]XX", code) and status // 100 == int(code[0]):
            return True
    return False


def _expected_media(responses: dict, status: int) -> list[dict]:
    selected = responses.get(str(status))
    if selected is None:
        selected = responses.get(f"{status // 100}XX")
    if selected is None:
        selected = responses.get("default")
    if not isinstance(selected, dict):
        return []
    return [
        item for item in (selected.get("content", []) or [])[:12]
        if isinstance(item, dict)
    ]


def _type_matches(value, schema_type: str) -> bool:
    if schema_type == "object":
        return isinstance(value, dict)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if schema_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "null":
        return value is None
    return True


def _path_template_matches(template_url: str, concrete_url: str) -> bool:
    """Match one concrete resource path to a single-segment OpenAPI path template."""
    try:
        template = urlsplit(str(template_url or ""))
        concrete = urlsplit(str(concrete_url or ""))
    except (TypeError, ValueError):
        return False
    if (
        template.scheme.casefold() != concrete.scheme.casefold()
        or template.netloc.casefold() != concrete.netloc.casefold()
    ):
        return False
    template_path = template.path.rstrip("/") or "/"
    concrete_path = concrete.path.rstrip("/") or "/"
    template_segments = template_path.strip("/").split("/") if template_path != "/" else []
    concrete_segments = concrete_path.strip("/").split("/") if concrete_path != "/" else []
    if len(template_segments) != len(concrete_segments):
        return False
    for template_segment, concrete_segment in zip(template_segments, concrete_segments):
        if re.fullmatch(r"\{[A-Za-z0-9_.-]+\}", template_segment):
            if not concrete_segment or "/" in concrete_segment:
                return False
        elif template_segment != concrete_segment:
            return False
    return True


def _schema_value_sha256(value: object) -> str:
    material = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8", "replace")
    return hashlib.sha256(material).hexdigest()


def _safe_schema_pattern(pattern: object, value: str) -> bool | None:
    """Evaluate only short, conservative regex patterns to avoid ReDoS from remote specs."""
    if not isinstance(pattern, str) or len(pattern) > 120 or len(value) > 512:
        return None
    if (
        re.search(r"\\[1-9]", pattern)
        or "(?" in pattern
        or re.search(r"\([^)]*[+*][^)]*\)[+*{]", pattern)
        or pattern.count("|") > 8
        or re.search(r"\{\d{4,}(?:,\d*)?\}", pattern)
    ):
        return None
    try:
        return re.search(pattern, value) is not None
    except re.error:
        return None


def _schema_format_valid(value: object, format_name: object) -> bool | None:
    if not isinstance(value, str) or len(value) > 1024 or not isinstance(format_name, str):
        return None
    try:
        if format_name == "date":
            date.fromisoformat(value)
            return True
        if format_name == "time":
            time.fromisoformat(value.replace("Z", "+00:00"))
            return True
        if format_name == "date-time":
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True
        if format_name == "uuid":
            import uuid
            uuid.UUID(value)
            return True
        if format_name == "email":
            return bool(re.fullmatch(r"[^@\s]{1,64}@[^@\s.]{1,63}(?:\.[^@\s.]{1,63})+", value))
        if format_name == "hostname":
            if len(value) > 253:
                return False
            labels = value.rstrip(".").split(".")
            return bool(labels) and all(
                0 < len(label) <= 63
                and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                for label in labels
            )
        if format_name in {"ipv4", "ipv6"}:
            address = ipaddress.ip_address(value)
            return address.version == (4 if format_name == "ipv4" else 6)
        if format_name in {"uri", "url"}:
            parsed = urlsplit(value)
            return bool(parsed.scheme and (parsed.netloc or format_name == "uri"))
    except (ValueError, TypeError, OverflowError):
        return False
    return None


def _validate_json_schema(value, schema: object, path=(), depth=0) -> list[str]:
    """Validate a bounded JSON Schema subset retained from the API contract."""
    if depth > MAX_SCHEMA_DEPTH or not isinstance(schema, dict):
        return []
    errors = []
    raw_type = schema.get("type")
    types = raw_type if isinstance(raw_type, list) else [raw_type]
    types = [item for item in types if isinstance(item, str)]
    if value is None:
        if types and "null" not in types and schema.get("nullable") is not True:
            errors.append("response_type_mismatch:" + ".".join(map(str, path))[:160])
            return errors
    elif types and not any(_type_matches(value, item) for item in types):
        errors.append("response_type_mismatch:" + ".".join(map(str, path))[:160])
        return errors

    enum_hashes = schema.get("enum_value_sha256")
    if isinstance(enum_hashes, list) and enum_hashes:
        if _schema_value_sha256(value) not in enum_hashes:
            errors.append("response_enum_violation:" + ".".join(map(str, path))[:160])

    for composition in ("oneOf", "anyOf", "allOf"):
        branches = schema.get(composition)
        if not isinstance(branches, list) or not branches:
            continue
        branch_errors = [
            _validate_json_schema(value, branch, path, depth + 1)
            for branch in branches[:8] if isinstance(branch, dict)
        ]
        matches = sum(not item for item in branch_errors)
        if composition == "oneOf" and matches != 1:
            errors.append("response_one_of_violation:" + ".".join(map(str, path))[:160])
        elif composition == "anyOf" and matches < 1:
            errors.append("response_any_of_violation:" + ".".join(map(str, path))[:160])
        elif composition == "allOf":
            for item in branch_errors:
                errors.extend(item)
                if len(errors) >= MAX_VIOLATIONS:
                    break

    if isinstance(value, dict):
        minimum = schema.get("minProperties")
        maximum = schema.get("maxProperties")
        if isinstance(minimum, int) and len(value) < minimum:
            errors.append("response_min_properties_violation:" + ".".join(map(str, path))[:160])
        if isinstance(maximum, int) and len(value) > maximum:
            errors.append("response_max_properties_violation:" + ".".join(map(str, path))[:160])
        properties = schema.get("properties", {})
        properties = properties if isinstance(properties, dict) else {}
        for required in schema.get("required", [])[:50] if isinstance(schema.get("required"), list) else []:
            if isinstance(required, str) and required not in value:
                errors.append("response_required_property_missing:" + ".".join((*path, required))[:160])
        additional = schema.get("additionalProperties")
        if additional is False:
            for name in value:
                if name not in properties:
                    errors.append("response_additional_property_not_allowed:" + ".".join((*path, str(name)))[:160])
                    if len(errors) >= MAX_VIOLATIONS:
                        break
        for name, child_schema in list(properties.items())[:50]:
            if name not in value or not isinstance(child_schema, dict):
                continue
            if child_schema.get("writeOnly") is True:
                errors.append("write_only_property_present_in_response:" + ".".join((*path, name))[:160])
            errors.extend(_validate_json_schema(
                value[name], child_schema, (*path, name), depth + 1
            ))
            if len(errors) >= MAX_VIOLATIONS:
                break
        if isinstance(additional, dict):
            for name, child_value in value.items():
                if name not in properties:
                    errors.extend(_validate_json_schema(
                        child_value, additional, (*path, str(name)), depth + 1
                    ))
                    if len(errors) >= MAX_VIOLATIONS:
                        break

    elif isinstance(value, list):
        minimum = schema.get("minItems")
        maximum = schema.get("maxItems")
        if isinstance(minimum, int) and len(value) < minimum:
            errors.append("response_min_items_violation:" + ".".join(map(str, path))[:160])
        if isinstance(maximum, int) and len(value) > maximum:
            errors.append("response_max_items_violation:" + ".".join(map(str, path))[:160])
        if schema.get("uniqueItems") is True:
            fingerprints = [_schema_value_sha256(item) for item in value]
            if len(fingerprints) != len(set(fingerprints)):
                errors.append("response_unique_items_violation:" + ".".join(map(str, path))[:160])
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value[:50]):
                errors.extend(_validate_json_schema(item, item_schema, (*path, index), depth + 1))
                if len(errors) >= MAX_VIOLATIONS:
                    break

    elif isinstance(value, str):
        minimum = schema.get("minLength")
        maximum = schema.get("maxLength")
        if isinstance(minimum, int) and len(value) < minimum:
            errors.append("response_min_length_violation:" + ".".join(map(str, path))[:160])
        if isinstance(maximum, int) and len(value) > maximum:
            errors.append("response_max_length_violation:" + ".".join(map(str, path))[:160])
        pattern_match = _safe_schema_pattern(schema.get("pattern"), value)
        if pattern_match is False:
            errors.append("response_pattern_violation:" + ".".join(map(str, path))[:160])
        format_match = _schema_format_valid(value, schema.get("format"))
        if format_match is False:
            errors.append("response_format_violation:" + ".".join(map(str, path))[:160])

    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        exclusive_minimum = schema.get("exclusiveMinimum")
        exclusive_maximum = schema.get("exclusiveMaximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append("response_minimum_violation:" + ".".join(map(str, path))[:160])
        if isinstance(maximum, (int, float)) and value > maximum:
            errors.append("response_maximum_violation:" + ".".join(map(str, path))[:160])
        if isinstance(exclusive_minimum, (int, float)) and value <= exclusive_minimum:
            errors.append("response_exclusive_minimum_violation:" + ".".join(map(str, path))[:160])
        elif exclusive_minimum is True and isinstance(minimum, (int, float)) and value <= minimum:
            errors.append("response_exclusive_minimum_violation:" + ".".join(map(str, path))[:160])
        if isinstance(exclusive_maximum, (int, float)) and value >= exclusive_maximum:
            errors.append("response_exclusive_maximum_violation:" + ".".join(map(str, path))[:160])
        elif exclusive_maximum is True and isinstance(maximum, (int, float)) and value >= maximum:
            errors.append("response_exclusive_maximum_violation:" + ".".join(map(str, path))[:160])
        multiple = schema.get("multipleOf")
        if isinstance(multiple, (int, float)) and multiple > 0:
            quotient = value / multiple
            if not math.isclose(quotient, round(quotient), rel_tol=1e-9, abs_tol=1e-9):
                errors.append("response_multiple_of_violation:" + ".".join(map(str, path))[:160])

    return list(dict.fromkeys(errors))[:MAX_VIOLATIONS]


def _json_property_paths(value: object, prefix=(), depth=0, output=None):
    """Collect property paths only; never retain or return field values."""
    output = output if output is not None else set()
    if depth > 8 or len(output) >= 500:
        return output
    if isinstance(value, dict):
        for name, child in list(value.items())[:100]:
            if not isinstance(name, str) or not name or len(name) > 120:
                continue
            path = ".".join((*prefix, name))
            output.add(path)
            _json_property_paths(child, (*prefix, name), depth + 1, output)
            if len(output) >= 500:
                break
    elif isinstance(value, list):
        for index, child in enumerate(value[:50]):
            _json_property_paths(child, (*prefix, str(index)), depth + 1, output)
            if len(output) >= 500:
                break
    return output


def _synthetic_value(schema: dict):
    """Generate inert synthetic input; never replay example/default values."""
    schema = schema if isinstance(schema, dict) else {}
    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        schema_type = next((item for item in schema_type if item != "null"), "string")
    if schema_type == "integer":
        value = schema.get("minimum", 1)
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 1
    if schema_type == "number":
        value = schema.get("minimum", 1.0)
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 1.0
    if schema_type == "boolean":
        return True
    if schema_type == "array":
        return []
    if schema_type == "object":
        return {}
    min_length = schema.get("minLength", 0)
    try:
        min_length = max(0, min(int(min_length), 64))
    except (TypeError, ValueError, OverflowError):
        min_length = 0
    max_length = schema.get("maxLength", 64)
    try:
        max_length = max(1, min(int(max_length), 128))
    except (TypeError, ValueError, OverflowError):
        max_length = 64
    return ("esscan-test" + ("x" * 64))[:max(1, min(max_length, max(11, min_length)))]


class APIContractSecurityModule(ScannerModule):
    """Exercise OpenAPI GET contracts, validation boundaries, auth requirements and opted-in BOLA fixtures."""

    PHASE = 4
    MAX_OPERATIONS = MAX_OPERATIONS
    MAX_REQUESTS = MAX_REQUESTS

    def run(self):
        forms = self.context.snapshot_shared_data("forms_found", []) or []
        operations = []
        seen = set()
        for form in forms:
            if not isinstance(form, dict) or form.get("source") != "openapi":
                continue
            contract = form.get("api_contract")
            if not isinstance(contract, dict) or contract.get("kind") != "openapi":
                continue
            key = (
                str(form.get("url") or ""),
                str(form.get("method") or "GET").upper(),
                str(contract.get("operation_id") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            operations.append((form, contract))
        operations = operations[: self.MAX_OPERATIONS]

        summary = {
            "operations_discovered": len(operations),
            "operations_eligible": 0,
            "operations_tested": 0,
            "operations_skipped": 0,
            "requests_sent": 0,
            "requests_blocked": 0,
            "request_contract_probes": 0,
            "response_contracts_checked": 0,
            "contract_mismatches": 0,
            "authentication_contract_candidates": 0,
            "authentication_checks_skipped_no_authenticated_session": 0,
            "mass_assignment_review_candidates": 0,
            "bola_fixtures_configured": 0,
            "bola_fixtures_tested": 0,
            "bola_verified": 0,
            "bola_rejected": 0,
            "bola_not_tested": 0,
            "bopla_fixtures_tested": 0,
            "bopla_verified": 0,
            "bopla_rejected": 0,
            "bopla_not_tested": 0,
            "state_changing_requests_sent": False,
        }
        self._requests = 0
        self._request_cap_reached = False

        for form, contract in operations:
            # Contract-only BOPLA/Mass Assignment review is passive and applies
            # to write operations too; it never submits or mutates a request.
            summary["mass_assignment_review_candidates"] += (
                self._review_mass_assignment_contract(form, contract)
            )
            if self.context.remaining_scan_seconds <= 1 or self._requests >= self.MAX_REQUESTS:
                summary["operations_skipped"] += 1
                continue
            reason = self._preflight(form, contract)
            if reason:
                summary["operations_skipped"] += 1
                continue
            summary["operations_eligible"] += 1
            result = self._test_read_only_operation(form, contract)
            summary["operations_tested"] += 1
            summary["requests_sent"] += result["requests_sent"]
            summary["requests_blocked"] += result["requests_blocked"]
            summary["request_contract_probes"] += result["request_contract_probes"]
            summary["response_contracts_checked"] += result["response_contracts_checked"]
            summary["contract_mismatches"] += result["contract_mismatches"]
            summary["authentication_contract_candidates"] += result["authentication_contract_candidates"]
            summary["mass_assignment_review_candidates"] += result["mass_assignment_review_candidates"]

        bola = self._run_bola_fixtures(operations)
        summary.update({
            "bola_fixtures_configured": bola["configured"],
            "bola_fixtures_tested": bola["tested"],
            "bola_verified": bola["verified"],
            "bola_rejected": bola["rejected"],
            "bola_not_tested": bola["not_tested"],
            "bopla_fixtures_tested": bola["bopla_tested"],
            "bopla_verified": bola["bopla_verified"],
            "bopla_rejected": bola["bopla_rejected"],
            "bopla_not_tested": bola["bopla_not_tested"],
            "bopla_not_tested_reasons": dict(bola.get("bopla_not_tested_reasons", {})),
            "bola_not_tested_reasons": dict(bola.get("not_tested_reasons", {})),
        })
        summary["requests_sent"] += bola["requests_sent"]
        summary["requests_blocked"] += bola["requests_blocked"]

        authorization_matrix = self._run_authorization_matrix(operations)
        summary.update({
            "authorization_matrix_identities_configured": authorization_matrix["identities_configured"],
            "authorization_matrix_roles_configured": authorization_matrix["roles_configured"],
            "authorization_matrix_fixtures_configured": authorization_matrix["fixtures_configured"],
            "authorization_matrix_cells_tested": authorization_matrix["cells_tested"],
            "authorization_matrix_cells_passed": authorization_matrix["cells_passed"],
            "authorization_matrix_cells_inconclusive": authorization_matrix["cells_inconclusive"],
            "authorization_matrix_inconclusive_reasons": dict(authorization_matrix["inconclusive_reasons"]),
            "authorization_matrix_violations": authorization_matrix["violations"],
            "authorization_matrix_unexpected_denials": authorization_matrix["unexpected_denials"],
            "authorization_matrix_not_tested": authorization_matrix["not_tested"],
            "authorization_matrix_not_tested_reasons": dict(authorization_matrix["not_tested_reasons"]),
            "authorization_matrix_requests_sent": authorization_matrix["requests_sent"],
            "authorization_matrix_requests_blocked": authorization_matrix["requests_blocked"],
            "authorization_matrix_state_changing_requests_sent": False,
        })
        summary["requests_sent"] += authorization_matrix["requests_sent"]
        summary["requests_blocked"] += authorization_matrix["requests_blocked"]

        summary["state_changing_requests_sent"] = False
        self.context.set_shared_data("api_security_summary", summary)
        self.logger.info("API contract security assessment summary: %s", summary)

    def _preflight(self, form: dict, contract: dict) -> str:
        url = str(form.get("url") or "")
        method = str(contract.get("method") or form.get("method") or "GET").upper()
        if method != "GET":
            return "automatic_contract_probe_is_read_only_get_only"
        if "{" in url or "}" in url:
            return "unresolved_path_parameter_requires_fixture"
        if not self.context.is_in_scope(url):
            return "endpoint_outside_scope"
        options = getattr(self.context, "options", {}) or {}
        if not is_critical_route_active_test_allowed(url, options):
            return "critical_route_requires_exact_path_approval"
        if is_stateful_request_target(url):
            return "stateful_route_not_eligible"
        parsed = urlsplit(url)
        return "" if parsed.scheme in {"http", "https"} and parsed.hostname else "invalid_endpoint"

    def _request(self, url: str, params: dict, *, isolated_session=None):
        if self._requests >= self.MAX_REQUESTS or self.context.remaining_scan_seconds <= 1:
            self._request_cap_reached = True
            return None, "request_budget_exhausted", False
        self._requests += 1
        try:
            if isolated_session is not None:
                response = self.context.make_scoped_session_request(
                    isolated_session,
                    "GET",
                    url,
                    params=params or None,
                    timeout=8,
                    allow_redirects=False,
                    stream=True,
                )
            else:
                response = self.context.make_request(
                    "GET",
                    url,
                    params=params or None,
                    timeout=8,
                    allow_redirects=False,
                    stream=True,
                    observe_passive=False,
                )
        except Exception as exc:
            self.logger.debug("API contract request stopped safely (%s).", type(exc).__name__)
            return None, type(exc).__name__, False
        return response, "response_received" if response is not None else "request_blocked_or_unavailable", True

    @staticmethod
    def _close_response(response):
        """Close a streamed HTTP response without masking the scanner result."""
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    @staticmethod
    def _read_bounded_response_text(response, max_bytes: int = MAX_BODY_BYTES):
        """Read response content incrementally and reject bodies above the evidence cap."""
        if response is None:
            return None
        try:
            limit = max(1, int(max_bytes))
            headers = getattr(response, "headers", {}) or {}
            try:
                declared_length = int(
                    headers.get("Content-Length", headers.get("content-length", 0)) or 0
                )
            except (TypeError, ValueError):
                declared_length = 0
            if declared_length > limit:
                return None

            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                body = bytearray()
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        chunk = str(chunk).encode("utf-8", "replace")
                    if len(body) + len(chunk) > limit:
                        return None
                    body.extend(chunk)
                encoding = str(getattr(response, "encoding", None) or "utf-8")
                try:
                    return bytes(body).decode(encoding, errors="replace")
                except LookupError:
                    return bytes(body).decode("utf-8", errors="replace")

            # Small test doubles and compatibility adapters may expose text only.
            # Production requests responses use iter_content because stream=True.
            raw = getattr(response, "text", "") or ""
            if not isinstance(raw, str):
                raw = str(raw)
            if len(raw.encode("utf-8", "replace")) > limit:
                return None
            return raw
        except Exception:
            return None
        finally:
            APIContractSecurityModule._close_response(response)

    @staticmethod
    def _query_parameters(contract: dict) -> dict:
        parameters = contract.get("parameters", [])
        output = {}
        for item in (parameters if isinstance(parameters, list) else [])[:MAX_QUERY_PARAMETERS]:
            if not isinstance(item, dict) or str(item.get("in") or "").casefold() != "query":
                continue
            name = str(item.get("name") or "")
            if not name or _SENSITIVE_NAME.search(name):
                continue
            schema = item.get("schema", {})
            if not isinstance(schema, dict) or schema.get("enum_count"):
                continue
            # Required query values are generated; optional values are omitted
            # unless they are primitive and have a declared type contract.
            if item.get("required") or schema.get("type") in {"integer", "number", "boolean"}:
                output[name] = _synthetic_value(schema)
        return output

    def _test_read_only_operation(self, form: dict, contract: dict) -> dict:
        result = {
            "requests_sent": 0,
            "requests_blocked": 0,
            "request_contract_probes": 0,
            "response_contracts_checked": 0,
            "contract_mismatches": 0,
            "authentication_contract_candidates": 0,
            "mass_assignment_review_candidates": 0,
        }
        url = str(form.get("url") or "")
        params = self._query_parameters(contract)
        baseline, status, sent = self._request(url, params)
        result["requests_sent"] += int(sent and baseline is not None)
        result["requests_blocked"] += int(sent and baseline is None)
        if baseline is None or not got_response(baseline):
            return result

        baseline_status = int(getattr(baseline, "status_code", 0) or 0)
        response_contract = contract.get("responses", {})
        response_contract = response_contract if isinstance(response_contract, dict) else {}
        expected_codes = list(response_contract.keys())
        matched_status = _matches_status(baseline_status, expected_codes)
        media_records = _expected_media(response_contract, baseline_status)
        body_text = self._read_bounded_response_text(baseline) or ""
        response_hash = hashlib.sha256(
            body_text.encode("utf-8", "replace")
        ).hexdigest()
        response_headers = getattr(baseline, "headers", {}) or {}
        actual_content_type = str(
            response_headers.get("Content-Type", response_headers.get("content-type", ""))
        ).split(";", 1)[0].strip().lower()

        contract_errors = []
        if expected_codes and not matched_status and _is_success(baseline_status):
            contract_errors.append("undocumented_success_status")
        json_media = [
            item for item in media_records
            if "json" in str(item.get("content_type") or "").lower()
        ]
        response_schema_errors = []
        if json_media and body_text:
            try:
                decoded = json.loads(body_text)
            except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
                contract_errors.append("documented_json_response_not_valid_json")
                decoded = None
            if decoded is not None:
                schema = next((
                    item.get("schema", {}) for item in json_media
                    if isinstance(item.get("schema"), dict)
                ), {})
                response_schema_errors = _validate_json_schema(decoded, schema)
                contract_errors.extend(response_schema_errors)
        if json_media and actual_content_type and "json" not in actual_content_type:
            contract_errors.append("documented_json_content_type_mismatch")

        if _is_success(baseline_status):
            result["response_contracts_checked"] += 1
        if contract_errors:
            result["contract_mismatches"] += 1
            self._add_contract_finding(
                name="OpenAPI Response Contract Mismatch",
                severity="Low",
                cwe="CWE-20",
                url=url,
                contract=contract,
                parameter="",
                evidence={
                    "url": url,
                    "method": "GET",
                    "operation_id": contract.get("operation_id") or "",
                    "response_status": baseline_status,
                    "response_content_type": actual_content_type,
                    "response_hash": response_hash,
                    "contract_response_statuses": expected_codes[:20],
                    "contract_violation_codes": list(dict.fromkeys(contract_errors))[:MAX_VIOLATIONS],
                    "candidate_only": True,
                    "response_body_persisted": False,
                },
                confidence=0.45,
            )

        # Required-input omission test: read-only GET only, one required query
        # parameter per operation. A successful response is a contract mismatch,
        # not proof of an exploitable vulnerability.
        required_queries = [
            item for item in contract.get("parameters", [])
            if isinstance(item, dict)
            and item.get("required") is True
            and item.get("in") == "query"
            and item.get("name")
            and not _SENSITIVE_NAME.search(str(item.get("name")))
        ]
        if required_queries and _is_success(baseline_status) and not self._request_cap_reached:
            parameter = required_queries[0]
            missing_name = str(parameter["name"])
            reduced = {key: value for key, value in params.items() if key != missing_name}
            response, _reason, sent = self._request(url, reduced)
            result["requests_sent"] += int(sent and response is not None)
            result["requests_blocked"] += int(sent and response is None)
            result["request_contract_probes"] += 1
            probe_status = int(getattr(response, "status_code", 0) or 0) if response is not None else 0
            self._close_response(response)
            if response is not None and _is_success(probe_status):
                result["contract_mismatches"] += 1
                self._add_contract_finding(
                    name="OpenAPI Required Parameter Accepted When Omitted",
                    severity="Low",
                    cwe="CWE-20",
                    url=url,
                    contract=contract,
                    parameter=missing_name,
                    evidence={
                        "url": url,
                        "method": "GET",
                        "operation_id": contract.get("operation_id") or "",
                        "parameter": missing_name,
                        "input_location": "query",
                        "baseline_status": baseline_status,
                        "probe_status": probe_status,
                        "probe_kind": "required_parameter_omitted",
                        "candidate_only": True,
                    },
                    confidence=0.40,
                )

        # One incompatible primitive type probe per operation. Never test
        # credentials, path identifiers, body mutation, or write operations.
        typed_queries = [
            item for item in contract.get("parameters", [])
            if isinstance(item, dict)
            and item.get("in") == "query"
            and str(item.get("schema", {}).get("type") or "") in _TYPE_PROBES
            and item.get("name")
            and not _SENSITIVE_NAME.search(str(item.get("name")))
        ]
        if typed_queries and _is_success(baseline_status) and not self._request_cap_reached:
            parameter = typed_queries[0]
            name = str(parameter["name"])
            invalid_params = dict(params)
            invalid_params[name] = _TYPE_PROBES[str(parameter["schema"]["type"])]
            response, _reason, sent = self._request(url, invalid_params)
            result["requests_sent"] += int(sent and response is not None)
            result["requests_blocked"] += int(sent and response is None)
            result["request_contract_probes"] += 1
            probe_status = int(getattr(response, "status_code", 0) or 0) if response is not None else 0
            self._close_response(response)
            if response is not None and _is_success(probe_status):
                result["contract_mismatches"] += 1
                self._add_contract_finding(
                    name="OpenAPI Parameter Type Validation Candidate",
                    severity="Info",
                    cwe="CWE-20",
                    url=url,
                    contract=contract,
                    parameter=name,
                    evidence={
                        "url": url,
                        "method": "GET",
                        "operation_id": contract.get("operation_id") or "",
                        "parameter": name,
                        "input_location": "query",
                        "declared_type": parameter.get("schema", {}).get("type"),
                        "probe_status": probe_status,
                        "probe_kind": "incompatible_primitive_type",
                        "candidate_only": True,
                    },
                    confidence=0.30,
                )

        # Check security requirements using an isolated empty session. Cookies,
        # login state, and bearer headers from the primary scan are not forwarded.
        if contract.get("security_required") is True and _is_success(baseline_status):
            options = getattr(self.context, "options", {}) or {}
            authenticated_session_present = bool(
                options.get("cookies")
                or options.get("username_value")
                or options.get("username_value_2")
                or options.get("authorization_header")
            )
            if not authenticated_session_present:
                result["authentication_checks_skipped_no_authenticated_session"] += 1
            else:
                session = self.context.create_scoped_session()
                try:
                    anonymous, _reason, sent = self._request(url, params, isolated_session=session)
                finally:
                    try:
                        session.close()
                    except Exception:
                        pass
                result["requests_sent"] += int(sent and anonymous is not None)
                result["requests_blocked"] += int(sent and anonymous is None)
                anonymous_status = int(getattr(anonymous, "status_code", 0) or 0) if anonymous is not None else 0
                self._close_response(anonymous)
                if anonymous is not None and _is_success(anonymous_status):
                    result["authentication_contract_candidates"] += 1
                    self._add_contract_finding(
                        name="OpenAPI Authentication Requirement Mismatch Candidate",
                        severity="Info",
                        cwe="CWE-306",
                        url=url,
                        contract=contract,
                        parameter="",
                        evidence={
                            "url": url,
                            "method": "GET",
                            "operation_id": contract.get("operation_id") or "",
                            "security_required": True,
                            "security_schemes": contract.get("security_schemes", [])[:10],
                            "authenticated_status": baseline_status,
                            "anonymous_status": anonymous_status,
                            "candidate_only": True,
                            "anonymous_response_body_persisted": False,
                        },
                        confidence=0.35,
                    )

        return result

    def _review_mass_assignment_contract(self, form: dict, contract: dict) -> int:
        """Flag writable privilege-sensitive schema fields without sending a write request."""
        properties_seen = []
        request_body = contract.get("request_body", {})
        if isinstance(request_body, dict):
            for media in (request_body.get("content", []) or [])[:12]:
                schema = media.get("schema", {}) if isinstance(media, dict) else {}
                properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
                if isinstance(properties, dict):
                    for name, field_schema in properties.items():
                        if (
                            isinstance(name, str)
                            and _PRIVILEGED_PROPERTY.search(name)
                            and isinstance(field_schema, dict)
                            and field_schema.get("readOnly") is not True
                        ):
                            properties_seen.append(name)
        properties_seen = sorted(set(properties_seen))
        if not properties_seen:
            return 0
        url = str(form.get("url") or "")
        self._add_contract_finding(
            name="API Writable Privileged Property Review Candidate",
            severity="Info",
            cwe="CWE-915",
            url=url,
            contract=contract,
            parameter="",
            evidence={
                "url": url,
                "method": str(contract.get("method") or "GET"),
                "operation_id": contract.get("operation_id") or "",
                "writable_privileged_property_names": properties_seen[:20],
                "active_mass_assignment_probe_performed": False,
                "synthetic_fixture_required": True,
                "candidate_only": True,
            },
            confidence=0.35,
        )
        return 1

    def _add_contract_finding(
        self, *, name, severity, cwe, url, contract, parameter, evidence, confidence
    ):
        self.context.add_vulnerability(
            name=name,
            severity=severity,
            description=(
                "An in-scope read-only API observation did not fully match its OpenAPI contract. "
                "This is a contract/security review candidate, not proof of exploitable impact."
            ),
            cwe=cwe,
            remediation=(
                "Keep OpenAPI schemas synchronized with runtime behavior, validate input types and "
                "required fields on the server, and enforce authentication and object/property-level "
                "authorization independently of client-supplied values."
            ),
            evidence={
                **evidence,
                "parameter": parameter or evidence.get("parameter", ""),
                "input_location": evidence.get("input_location", ""),
                "url": url,
                "method": str(contract.get("method") or "GET"),
                "operation_id": str(contract.get("operation_id") or "")[:120],
                "contract_version": str(contract.get("version") or "")[:24],
                "document_url": str(contract.get("document_url") or ""),
                "finding_type": "api_contract_mismatch",
            },
            confidence=confidence,
        )

    @staticmethod
    def _cookie_fingerprint(cookies) -> str:
        values = []
        if isinstance(cookies, str):
            cookies = [cookies]
        elif isinstance(cookies, dict):
            if "name" in cookies and "value" in cookies:
                cookies = [cookies]
            else:
                cookies = [{"name": key, "value": value} for key, value in cookies.items()]
        if not isinstance(cookies, (list, tuple, set)):
            return ""
        for item in cookies:
            if isinstance(item, dict):
                name, value = str(item.get("name") or ""), str(item.get("value") or "")
            elif isinstance(item, str) and "=" in item:
                name, value = item.split("=", 1)
            else:
                continue
            if name and value:
                values.append((name.strip(), value.strip()))
        if not values:
            return ""
        return hashlib.sha256(
            json.dumps(sorted(values), separators=(",", ":")).encode("utf-8", "replace")
        ).hexdigest()

    @staticmethod
    def _identity_fingerprint(cookies, headers=None, anonymous=False) -> str:
        cookie_fingerprint = APIContractSecurityModule._cookie_fingerprint(cookies)
        header_material = sorted(
            (str(name).casefold(), str(value))
            for name, value in (headers.items() if isinstance(headers, dict) else [])
        )
        if anonymous and not cookie_fingerprint and not header_material:
            return hashlib.sha256(b"anonymous-test-identity").hexdigest()
        if not cookie_fingerprint and not header_material:
            return ""
        material = {
            "cookie_fingerprint": cookie_fingerprint,
            "headers": header_material,
        }
        return hashlib.sha256(
            json.dumps(material, separators=(",", ":")).encode("utf-8", "replace")
        ).hexdigest()

    def _build_identity_session(self, cookies, headers=None):
        session = self.context.create_scoped_session()
        if isinstance(cookies, str):
            cookies = [cookies]
        elif isinstance(cookies, dict):
            if "name" in cookies and "value" in cookies:
                cookies = [cookies]
            else:
                cookies = [{"name": key, "value": value} for key, value in cookies.items()]
        for item in cookies if isinstance(cookies, (list, tuple, set)) else []:
            if isinstance(item, dict):
                name, value = item.get("name"), item.get("value")
                if name and value is not None:
                    session.cookies.set(
                        str(name), str(value), domain=item.get("domain") or None,
                        path=item.get("path", "/"),
                    )
            elif isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                session.cookies.set(key.strip(), value.strip())
        if isinstance(headers, dict) and headers:
            session_headers = getattr(session, "headers", None)
            if callable(getattr(session_headers, "update", None)):
                session_headers.update(headers)
            else:
                setattr(session, "_scanner_identity_headers", dict(headers))
        return session

    def _run_bola_fixtures(self, operations: list[tuple[dict, dict]]) -> dict:
        options = getattr(self.context, "options", {}) or {}
        fixtures = options.get("api_bola_test_resources", [])
        configured = len(fixtures) if isinstance(fixtures, list) else 0
        result = {
            "configured": configured,
            "tested": 0,
            "verified": 0,
            "rejected": 0,
            "not_tested": 0,
            "bopla_tested": 0,
            "bopla_verified": 0,
            "bopla_rejected": 0,
            "bopla_not_tested": 0,
            "bopla_not_tested_reasons": {},
            "requests_sent": 0,
            "requests_blocked": 0,
            "not_tested_reasons": {},
        }
        def mark_not_tested(reason: str, count: int = 1):
            result["not_tested"] += count
            reasons = result["not_tested_reasons"]
            reasons[reason] = reasons.get(reason, 0) + count

        if not configured:
            return result
        enabled = (
            options.get("api_bola_test_authorized") is True
            and options.get("api_bola_synthetic_records_confirmed") is True
        )
        primary_cookies = options.get("cookies")
        secondary_cookies = options.get("victim_cookies")
        primary_fingerprint = self._cookie_fingerprint(primary_cookies)
        secondary_fingerprint = self._cookie_fingerprint(secondary_cookies)
        if not enabled or not primary_fingerprint or not secondary_fingerprint or primary_fingerprint == secondary_fingerprint:
            mark_not_tested("explicit_authorization_or_distinct_test_sessions_missing", configured)
            return result

        primary_session = self._build_identity_session(primary_cookies)
        secondary_session = self._build_identity_session(secondary_cookies)
        try:
            for fixture in fixtures[:20]:
                if self.context.remaining_scan_seconds <= 1 or self._requests + 2 > self.MAX_REQUESTS:
                    mark_not_tested("verification_time_or_request_budget_exhausted")
                    continue
                if not isinstance(fixture, dict):
                    mark_not_tested("fixture_must_be_an_object")
                    continue
                url = str(fixture.get("url") or "")
                owner = str(fixture.get("owner_account") or "").casefold()
                marker = str(fixture.get("owner_marker") or "")
                resource_marker = str(fixture.get("resource_marker") or "")
                operation_id = str(fixture.get("operation_id") or "")
                raw_restricted_properties = fixture.get("restricted_property_names", [])
                restricted_properties = [
                    str(item).strip()
                    for item in (raw_restricted_properties if isinstance(raw_restricted_properties, list) else [])[:20]
                    if isinstance(item, str)
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", item.strip())
                ]
                if restricted_properties and not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", resource_marker):
                    restricted_properties = []
                    result["bopla_not_tested"] += 1
                    reasons = result["bopla_not_tested_reasons"]
                    reasons["shared_synthetic_resource_marker_required"] = (
                        reasons.get("shared_synthetic_resource_marker_required", 0) + 1
                    )
                if fixture.get("synthetic") is not True or owner not in {"primary", "secondary"} or not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", marker) or not url:
                    mark_not_tested("invalid_synthetic_fixture_metadata")
                    continue
                if not self.context.is_in_scope(url):
                    mark_not_tested("fixture_outside_scope")
                    continue
                if not is_critical_route_active_test_allowed(url, options):
                    mark_not_tested("critical_route_requires_exact_path_approval")
                    continue
                if is_stateful_request_target(url):
                    mark_not_tested("stateful_route_not_eligible")
                    continue
                matching_operation = next((
                    (form, contract) for form, contract in operations
                    if str(contract.get("operation_id") or "") == operation_id
                    and _path_template_matches(str(form.get("url") or ""), url)
                    and str(contract.get("method") or "").upper() == "GET"
                ), None)
                if matching_operation is None or "{" in url or "}" in url:
                    mark_not_tested("no_matching_openapi_get_path_template")
                    continue

                owner_session = primary_session if owner == "primary" else secondary_session
                other_session = secondary_session if owner == "primary" else primary_session
                owner_response, _, owner_sent = self._request(url, {}, isolated_session=owner_session)
                other_response, _, other_sent = self._request(url, {}, isolated_session=other_session)
                result["requests_sent"] += int(owner_sent and owner_response is not None) + int(other_sent and other_response is not None)
                result["requests_blocked"] += int(owner_sent and owner_response is None) + int(other_sent and other_response is None)
                if owner_response is None or other_response is None:
                    self._close_response(owner_response)
                    self._close_response(other_response)
                    mark_not_tested("owner_or_other_identity_request_unavailable")
                    continue
                result["tested"] += 1
                owner_status = int(getattr(owner_response, "status_code", 0) or 0)
                other_status = int(getattr(other_response, "status_code", 0) or 0)
                owner_body = self._read_bounded_response_text(owner_response) or ""
                other_body = self._read_bounded_response_text(other_response) or ""
                owner_ok = _is_success(owner_status) and marker in owner_body
                other_ok = _is_success(other_status) and marker in other_body

                if restricted_properties:
                    try:
                        owner_json = json.loads(owner_body)
                        other_json = json.loads(other_body) if _is_success(other_status) else None
                    except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
                        owner_json = other_json = None
                    owner_paths = _json_property_paths(owner_json) if owner_json is not None else set()
                    other_paths = _json_property_paths(other_json) if other_json is not None else set()
                    owner_visible = sorted({
                        path for path in owner_paths
                        if path.casefold() in {name.casefold() for name in restricted_properties}
                        or path.split(".")[-1].casefold() in {name.casefold() for name in restricted_properties}
                    })[:20]
                    foreign_visible = sorted({
                        path for path in other_paths
                        if path.casefold() in {name.casefold() for name in restricted_properties}
                        or path.split(".")[-1].casefold() in {name.casefold() for name in restricted_properties}
                    })[:20]
                    same_synthetic_resource = bool(
                        resource_marker
                        and resource_marker in owner_body
                        and resource_marker in other_body
                    )
                    if (
                        owner_ok
                        and owner_visible
                        and _is_success(other_status)
                        and same_synthetic_resource
                    ):
                        result["bopla_tested"] += 1
                        if foreign_visible:
                            result["bopla_verified"] += 1
                            self.context.add_vulnerability(
                                name="Broken Object Property Level Authorization (Synthetic Restricted Fields Exposed)",
                                severity="High",
                                description=(
                                    "A property explicitly designated as owner-restricted in a synthetic API fixture "
                                    "was present for a second test identity on the same independently marked synthetic "
                                    "resource. Only property names and response hashes are retained."
                                ),
                                cwe="CWE-213",
                                remediation=(
                                    "Enforce property-level authorization in response serializers and data-access "
                                    "layers. Return only fields authorized for the authenticated principal."
                                ),
                                evidence={
                                    "url": url,
                                    "method": "GET",
                                    "operation_id": operation_id,
                                    "owner_account": owner,
                                    "owner_status": int(owner_status),
                                    "other_account_status": int(other_status),
                                    "owner_restricted_property_paths": owner_visible,
                                    "foreign_restricted_property_paths": foreign_visible,
                                    "owner_body_sha256": _sha256(owner_body),
                                    "other_body_sha256": _sha256(other_body),
                                    "owner_marker_sha256": _sha256(marker),
                                    "shared_resource_marker_sha256": _sha256(resource_marker),
                                    "same_synthetic_resource_observed": True,
                                    "synthetic_fixture_confirmed": True,
                                    "restricted_property_values_persisted": False,
                                    "state_change_attempted": False,
                                },
                                confidence=0.95,
                                source_module=self.__class__.__name__,
                            )
                        else:
                            result["bopla_rejected"] += 1
                    else:
                        result["bopla_not_tested"] += 1
                        reason = (
                            "owner_response_marker_missing" if not owner_ok
                            else "owner_restricted_properties_not_present" if not owner_visible
                            else "other_identity_response_not_successful" if not _is_success(other_status)
                            else "shared_synthetic_resource_marker_not_observed" if not same_synthetic_resource
                            else "restricted_property_comparison_unavailable"
                        )
                        bopla_reasons = result["bopla_not_tested_reasons"]
                        bopla_reasons[reason] = bopla_reasons.get(reason, 0) + 1

                if owner_ok and other_ok:
                    result["verified"] += 1
                    self.context.add_vulnerability(
                        name="Broken Object-Level Authorization (Synthetic Cross-Account Read Confirmed)",
                        severity="High",
                        description=(
                            "A synthetic owner-only marker was returned to a different configured test identity "
                            "from the same inventoried GET operation. No state-changing request was sent."
                        ),
                        cwe="CWE-639",
                        remediation=(
                            "Enforce object ownership and tenant isolation on every object read. "
                            "Derive ownership from the authenticated principal, not from client-controlled identifiers."
                        ),
                        evidence={
                            "url": url,
                            "method": "GET",
                            "operation_id": operation_id,
                            "owner_account": owner,
                            "owner_status": int(owner_status),
                            "other_account_status": int(other_status),
                            "owner_body_sha256": _sha256(owner_body),
                            "other_body_sha256": _sha256(other_body),
                            "owner_marker_sha256": _sha256(marker),
                            "synthetic_fixture_confirmed": True,
                            "foreign_marker_observed": True,
                            "state_change_attempted": False,
                        },
                        confidence=0.95,
                        source_module=self.__class__.__name__,
                    )
                elif owner_ok and not _is_success(other_status):
                    result["rejected"] += 1
                else:
                    mark_not_tested("owner_marker_not_confirmed_or_foreign_marker_not_observed")
        finally:
            for session in (primary_session, secondary_session):
                try:
                    session.close()
                except Exception:
                    pass
        return result

    def _run_authorization_matrix(self, operations: list[tuple[dict, dict]]) -> dict:
        """Compare declared allow/deny policy across distinct identities on synthetic GET resources."""
        options = getattr(self.context, "options", {}) or {}
        identities = options.get("api_authorization_test_identities", [])
        fixtures = options.get("api_authorization_matrix_fixtures", [])
        identities = identities if isinstance(identities, list) else []
        fixtures = fixtures if isinstance(fixtures, list) else []
        roles = sorted({
            str(item.get("role") or "").casefold()
            for item in identities if isinstance(item, dict) and item.get("role")
        })
        self.context.set_shared_data("authorization_matrix_cells", [])
        result = {
            "identities_configured": len(identities),
            "roles_configured": len(roles),
            "fixtures_configured": len(fixtures),
            "cells_tested": 0,
            "cells_passed": 0,
            "cells_inconclusive": 0,
            "inconclusive_reasons": {},
            "violations": 0,
            "unexpected_denials": 0,
            "not_tested": 0,
            "not_tested_reasons": {},
            "requests_sent": 0,
            "requests_blocked": 0,
        }

        def skip(reason: str, count: int = 1):
            result["not_tested"] += count
            reasons = result["not_tested_reasons"]
            reasons[reason] = reasons.get(reason, 0) + count

        def mark_inconclusive(reason: str):
            result["cells_inconclusive"] += 1
            reasons = result["inconclusive_reasons"]
            reasons[reason] = reasons.get(reason, 0) + 1

        if not identities and not fixtures:
            return result
        if (
            options.get("api_authorization_matrix_authorized") is not True
            or options.get("api_authorization_matrix_synthetic_records_confirmed") is not True
            or len(identities) < 2
            or len(roles) < 2
            or not fixtures
        ):
            skip("explicit_multi_role_consent_distinct_identities_and_synthetic_fixtures_required", max(1, len(fixtures)))
            return result

        sessions = {}
        try:
            for identity in identities[:8]:
                if not isinstance(identity, dict):
                    continue
                identity_id = str(identity.get("identity_id") or "")
                role = str(identity.get("role") or "").casefold()
                cookies = identity.get("cookies", [])
                headers = identity.get("headers", {})
                anonymous = identity.get("anonymous") is True
                fingerprint = self._identity_fingerprint(cookies, headers, anonymous)
                if not identity_id or not role or not fingerprint:
                    skip("identity_authentication_material_missing")
                    continue
                if any(
                    existing.get("fingerprint") == fingerprint
                    for existing in sessions.values()
                ):
                    skip("duplicate_identity_authentication_session")
                    continue
                sessions[identity_id] = {
                    "role": role,
                    "fingerprint": fingerprint,
                    "anonymous": anonymous,
                    "session": self._build_identity_session(cookies, headers),
                }

            for fixture in fixtures[:12]:
                if not isinstance(fixture, dict):
                    skip("fixture_must_be_an_object")
                    continue
                url = str(fixture.get("url") or "")
                operation_id = str(fixture.get("operation_id") or "")
                resource_marker = str(fixture.get("resource_marker") or "")
                expectations = fixture.get("expected_access_by_role", {})
                if (
                    fixture.get("synthetic") is not True
                    or not url
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", resource_marker)
                    or not isinstance(expectations, dict)
                    or not self.context.is_in_scope(url)
                ):
                    skip("invalid_or_out_of_scope_synthetic_matrix_fixture")
                    continue
                if not is_critical_route_active_test_allowed(url, options):
                    skip("critical_route_requires_exact_path_approval")
                    continue
                if is_stateful_request_target(url):
                    skip("stateful_route_not_eligible")
                    continue
                matching_operation = next((
                    (form, contract) for form, contract in operations
                    if str(contract.get("operation_id") or "") == operation_id
                    and _path_template_matches(str(form.get("url") or ""), url)
                    and str(contract.get("method") or "").upper() == "GET"
                ), None)
                if matching_operation is None or "{" in url or "}" in url:
                    skip("no_matching_openapi_get_path_template")
                    continue

                fixture_cells = []
                for identity_index, (identity_id, identity) in enumerate(sessions.items()):
                    role = identity["role"]
                    expected = str(expectations.get(role) or "").casefold()
                    if expected not in {"allow", "deny"}:
                        skip("role_expectation_missing")
                        continue
                    if self.context.remaining_scan_seconds <= 1 or self._requests >= self.MAX_REQUESTS:
                        skip("verification_time_or_request_budget_exhausted", len(sessions) - identity_index)
                        break
                    response, _reason, sent = self._request(
                        url, {}, isolated_session=identity["session"]
                    )
                    if sent and response is not None:
                        result["requests_sent"] += 1
                    elif sent:
                        result["requests_blocked"] += 1
                    if response is None:
                        skip("identity_request_unavailable")
                        continue

                    status = int(getattr(response, "status_code", 0) or 0)
                    body = self._read_bounded_response_text(response) or ""
                    marker_observed = bool(
                        200 <= status < 300 and resource_marker in body
                    )
                    result["cells_tested"] += 1
                    cell = {
                        "identity_id": identity_id[:48],
                        "role": role[:48],
                        "url": url,
                        "operation_id": operation_id[:120],
                        "expected_access": expected,
                        "http_status": status,
                        "resource_marker_observed": marker_observed,
                        "resource_marker_sha256": _sha256(resource_marker),
                        "response_sha256": _sha256(body),
                        "response_values_persisted": False,
                        "cookie_values_persisted": False,
                    }
                    fixture_cells.append((cell, expected, marker_observed, status))

                # A deny response is only a policy pass when the same fixture has
                # first been proven reachable by at least one explicitly allowed role.
                allow_fixture_confirmed = any(
                    expected == "allow" and marker_observed
                    for _cell, expected, marker_observed, _status in fixture_cells
                )

                for cell, expected, marker_observed, status in fixture_cells:
                    if expected == "allow" and marker_observed:
                        cell["outcome"] = "passed"
                        result["cells_passed"] += 1
                    elif expected == "deny" and marker_observed:
                        cell["outcome"] = "verified_violation"
                        result["violations"] += 1
                        self.context.add_vulnerability(
                            name="Multi-Role Authorization Policy Violation (Synthetic Resource)",
                            severity="High",
                            description=(
                                "A synthetic resource marker was returned to an identity whose configured role "
                                "was explicitly expected to be denied access. The comparison used an operator-"
                                "declared OpenAPI GET operation and a dedicated test identity."
                            ),
                            cwe="CWE-862",
                            remediation=(
                                "Enforce role and resource authorization server-side for every API operation. "
                                "Use deny-by-default policy and test each role against owned and non-owned synthetic resources."
                            ),
                            evidence={
                                "url": url,
                                "method": "GET",
                                "operation_id": operation_id,
                                "identity_id": cell["identity_id"],
                                "role": cell["role"],
                                "expected_access": "deny",
                                "observed_access": "allow",
                                "http_status": status,
                                "resource_marker_sha256": _sha256(resource_marker),
                                "response_sha256": cell["response_sha256"],
                                "synthetic_fixture_confirmed": True,
                                "state_change_attempted": False,
                                "response_values_persisted": False,
                                "cookie_values_persisted": False,
                            },
                            confidence=0.97,
                            source_module=self.__class__.__name__,
                        )
                    elif expected == "allow" and status in {401, 403, 404}:
                        cell["outcome"] = "unexpected_denial"
                        result["unexpected_denials"] += 1
                    elif (
                        expected == "deny"
                        and status in {401, 403, 404}
                        and allow_fixture_confirmed
                    ):
                        cell["outcome"] = "passed"
                        result["cells_passed"] += 1
                    else:
                        cell["outcome"] = "inconclusive"
                        reason = (
                            "deny_policy_not_proven_by_http_status_and_allowed_identity"
                            if expected == "deny"
                            else "allow_policy_not_proven_by_synthetic_resource_marker"
                        )
                        mark_inconclusive(reason)

                    # Matrix output contains only labels, status, hashes, and booleans.
                    matrix_cells = self.context.get_shared_data("authorization_matrix_cells", []) or []
                    if isinstance(matrix_cells, list) and len(matrix_cells) < 256:
                        matrix_cells.append(cell)
                        self.context.set_shared_data("authorization_matrix_cells", matrix_cells)
        finally:
            for identity in sessions.values():
                try:
                    identity["session"].close()
                except Exception:
                    pass

        return result
