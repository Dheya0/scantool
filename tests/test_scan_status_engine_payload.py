"""Regression tests for the live execution-engine status payload."""

import json

from scanner.api_routes import _decode_status_json_field, _safe_rejected_module_summary


def test_status_json_decoder_accepts_valid_json_and_expected_types():
    info = {
        "scheduled_modules": json.dumps(["CrawlerModule", "HeaderModule"]),
        "module_states": json.dumps({"CrawlerModule": "completed"}),
    }

    assert _decode_status_json_field(info, "scheduled_modules", list, []) == [
        "CrawlerModule", "HeaderModule"
    ]
    assert _decode_status_json_field(info, "module_states", dict, {}) == {
        "CrawlerModule": "completed"
    }


def test_status_json_decoder_recovers_from_missing_malformed_and_wrong_type_values():
    assert _decode_status_json_field({}, "module_states", dict, {}) == {}
    assert _decode_status_json_field({"module_states": "{"}, "module_states", dict, {}) == {}
    assert _decode_status_json_field(
        {"scheduled_modules": '{"not":"a list"}'}, "scheduled_modules", list, []
    ) == []
    assert _decode_status_json_field(
        {"module_states": b'{"CrawlerModule":"running"}'}, "module_states", dict, {}
    ) == {"CrawlerModule": "running"}


def test_rejected_module_summary_only_exposes_bounded_identifiers_and_reason_codes():
    raw = [
        {
            "name": "BrokenModule",
            "reason": "module_import_failed",
            "phase": 4,
            "detail": "https://private.example/internal/path?token=secret",
        },
        {"name": "AnotherModule", "reason": "invalid_phase", "phase": "bad"},
        {"name": " " * 200, "reason": "invalid"},
        "not-an-object",
    ]

    result = _safe_rejected_module_summary(raw)

    assert result == [
        {"name": "BrokenModule", "reason": "module_import_failed", "phase": ""},
        {"name": "AnotherModule", "reason": "invalid_phase", "phase": "bad"},
    ]
    assert "private.example" not in repr(result)
    assert len(_safe_rejected_module_summary([{"name": "M", "reason": "x"}] * 250)) == 200


def test_module_name_normalizer_supports_legacy_metadata_records_and_deduplicates():
    from scanner.api_routes import _safe_module_name_list

    assert _safe_module_name_list([
        "CrawlerModule",
        {"name": "FingerprintModule", "reason": "technology_fingerprinting"},
        {"name": "CrawlerModule"},
        {"name": None},
        "  ",
    ]) == ["CrawlerModule", "FingerprintModule"]


def test_registry_failure_summary_does_not_expose_exception_payloads():
    from scanner.api_routes import _safe_registry_import_failure_summary

    raw = [{
        "module": "BrokenEngine",
        "reason": "import_failed",
        "error_type": "ModuleNotFoundError",
        "traceback": "/private/path/secret.py?token=hidden",
    }]
    summary = _safe_registry_import_failure_summary(raw)
    assert summary == [{
        "module": "BrokenEngine",
        "reason": "import_failed",
        "error_type": "ModuleNotFoundError",
    }]
    assert "private/path" not in repr(summary)
