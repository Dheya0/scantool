"""Regression tests for the live execution-engine status payload."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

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


def test_main_progress_status_decoder_and_safe_engine_payload():
    from scanner.main_routes import (
        _decode_scan_status_json_field,
        _safe_scan_status_module_names,
        _safe_scan_status_module_states,
        _safe_scan_status_module_details,
        _safe_scan_status_reason_entries,
    )

    info = {
        "scheduled_modules": json.dumps(["CrawlerModule", "HeaderModule"]),
        "module_states": json.dumps({
            "CrawlerModule": "completed",
            "HeaderModule": "running",
            "UnknownModule": "internal_debug",
        }),
    }
    scheduled = _decode_scan_status_json_field(info, "scheduled_modules", list, [])
    states = _safe_scan_status_module_states(
        _decode_scan_status_json_field(info, "module_states", dict, {})
    )

    assert scheduled == ["CrawlerModule", "HeaderModule"]
    assert states == {"CrawlerModule": "completed", "HeaderModule": "running"}
    assert _decode_scan_status_json_field({"module_states": "{"}, "module_states", dict, {}) == {}
    assert _safe_scan_status_module_names([
        "CrawlerModule",
        {"name": "FingerprintModule", "reason": "automatic"},
        {"name": "CrawlerModule"},
        "https://private.example/path",
    ]) == ["CrawlerModule", "FingerprintModule"]

    details = _safe_scan_status_module_details({
        "CrawlerModule": "Module completed using Authorization: Bearer secret-token",
        "OtherModule": "must not be exposed",
    }, ["CrawlerModule"])
    assert "secret-token" not in details["CrawlerModule"]
    assert "OtherModule" not in details

    failures = _safe_scan_status_reason_entries([{
        "module": "BrokenEngine",
        "reason": "import_failed",
        "error_type": "ModuleNotFoundError",
        "traceback": "/private/path/secret.py?token=hidden",
    }], "module")
    assert failures == [{
        "module": "BrokenEngine",
        "reason": "import_failed",
        "error_type": "ModuleNotFoundError",
    }]
    assert "private/path" not in repr(failures)


def test_live_progress_route_exposes_the_engine_fields_used_by_scan_progress_js():
    routes = (ROOT / "scanner" / "main_routes.py").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")
    route_start = routes.index("def scan_status_route(scan_id):")
    route_decorator_start = routes.rfind("@main_bp.route", 0, route_start)
    assert "@login_required" in routes[route_decorator_start:route_start]
    assert "@limiter.limit" in routes[route_decorator_start:route_start]
    route_end = routes.index("@main_bp.route", route_start + 1)
    status_route = routes[route_start:route_end]

    for field in (
        "available_modules", "scheduled_modules", "selected_modules",
        "auto_enabled_modules", "passive_observers", "registry_import_failures",
        "rejected_modules", "module_states", "module_state_details",
    ):
        assert f"'{field}'" in status_route
        assert f"data.{field}" in script
