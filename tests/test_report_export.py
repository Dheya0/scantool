"""Regression tests for safe structured report export."""

import json
from datetime import datetime, timezone
from types import SimpleNamespace

from scanner.main_routes import _build_safe_export_bundle, _csv_safe_cell


def test_safe_export_redacts_target_credentials_queries_and_raw_evidence():
    scan = SimpleNamespace(
        id="scan-123",
        target_url="https://operator:top-secret@example.test/account/77?access_token=private#section",
        created_at=datetime(2026, 12, 9, tzinfo=timezone.utc),
    )
    results = {
        "risk_score": 42,
        "scan_stats": {
            "total_requests": 17,
            "requests_blocked": 2,
            "api_token": "must-not-export",
            "status": "running",
        },
        "vulnerabilities": [{
            "name": "Reflected Input Candidate",
            "severity": "Medium",
            "cwe": "CWE-79",
            "confidence": 0.55,
            "description": "A bounded test detected an input-dependent response; access_token=secret-description and https://example.test/private/path?key=value.",
            "remediation": "Encode output according to its context.",
            "evidence": {
                "url": "https://operator:top-secret@example.test/search?q=private&session=secret",
                "method": "GET",
                "parameter": "q",
                "status_code": 200,
                "response_hash": "a" * 64,
                "payload_sent": "never-export-this-probe",
                "response_excerpt": "never-export-this-response-body",
                "cookie": "session=secret",
            },
        }],
    }

    exported = _build_safe_export_bundle(scan, results, "completed")
    serialized = json.dumps(exported, ensure_ascii=False)

    assert exported["scan"]["target_origin"] == "https://example.test"
    assert exported["findings"][0]["evidence"]["url"] == "https://example.test"
    assert exported["findings"][0]["evidence"]["parameter"] == "q"
    assert exported["scan_stats"]["total_requests"] == 17
    assert exported["scan_stats"]["status"] == "completed"
    for secret in (
        "operator", "top-secret", "private", "must-not-export", "secret-description",
        "never-export-this-probe", "never-export-this-response-body", "session=secret",
        "/account/77", "/search?q=",
    ):
        assert secret not in serialized


def test_csv_cells_are_safe_from_spreadsheet_formula_injection():
    assert _csv_safe_cell("=HYPERLINK(\"https://attacker.test\")").startswith("'=")
    assert _csv_safe_cell("@SUM(1,2)").startswith("'@")
    assert _csv_safe_cell("normal text") == "normal text"


def test_private_assessment_responses_are_not_cached():
    from werkzeug.wrappers import Response
    from scanner.main_routes import _apply_private_assessment_headers

    response = _apply_private_assessment_headers(Response("private report"))

    assert response.headers["Cache-Control"] == "private, no-store, max-age=0"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_authenticated_assessment_api_responses_are_not_cached():
    from werkzeug.wrappers import Response
    from scanner.api_routes import _apply_private_api_headers

    response = _apply_private_api_headers(Response("private API report"))

    assert response.headers["Cache-Control"] == "private, no-store, max-age=0"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_safe_exports_include_engine_lineage_pipeline_and_sanitized_relations():
    scan = SimpleNamespace(
        id="scan-lineage",
        target_url="https://example.test/private/path?session=should-not-export",
        created_at=datetime(2026, 12, 11, tzinfo=timezone.utc),
    )
    results = {
        "scan_stats": {"total_requests": 3},
        "pipeline": {
            "version": 1,
            "status": "partial",
            "flow": ["discovery", "application_graph", "detection", "correlation", "verification"],
            "stages": {
                "verification": {
                    "status": "completed",
                    "summary": {
                        "evidence_supported": 2,
                        "active_verification_performed": False,
                    },
                }
            },
            "claims": {"active_verification_performed": False},
        },
        "scan_coverage": {
            "overall_coverage_completeness": "partial",
            "module_execution_completeness": "complete",
            "surface_coverage_completeness": "partial",
            "selected_modules": ["SQLInjectionModule"],
            "scheduled_modules": ["SQLInjectionModule", "XSSModule"],
            "auto_enabled_modules": [{"name": "FingerprintModule", "reason": "technology_fingerprinting"}],
            "passive_observers": [{"name": "FingerprintModule", "source": "automatic"}],
            "module_registry": {
                "registered_count": 3,
                "healthy": False,
                "registered_modules": ["SQLInjectionModule", "XSSModule", "FingerprintModule"],
                "import_failures": [{
                    "module": "BrokenEngine",
                    "reason": "import_failed",
                    "error_type": "ModuleNotFoundError",
                    "traceback": "/private/secret/traceback.py?token=never-export",
                }],
            },
            "module_states": {"SQLInjectionModule": "completed", "XSSModule": "failed"},
            "counts": {"scheduled": 2, "completed": 1, "failed": 1},
            "asset_coverage_completeness": "partial",
            "asset_coverage": {
                "status": "partial",
                "coverage_percent": 50.0,
                "counts": {
                    "graph_assets": 6, "testable_assets": 4, "tested_assets": 2,
                    "partially_tested_assets": 0, "untested_assets": 2,
                    "testable_input_fields": 3, "tested_input_fields": 1,
                    "inventory_only_assets": 2,
                },
                "authentication_contexts_observed": [
                    "attacker:unauthenticated",
                    "victim:authentication_configured_unverified",
                    "private-cookie-value",
                ],
                "by_asset_type": {
                    "route": {"discovered": 2, "tested": 1, "untested": 1, "not_applicable": 0},
                },
                "module_gaps": [{
                    "module": "XSSModule", "state": "failed",
                    "reason_code": "module_import_failed",
                    "reason": "https://example.test/private/path?token=never-export",
                }],
                "assets": [{
                    "asset_key": "a" * 64,
                    "asset_type": "route",
                    "label": "/private/sensitive-route",
                    "locator": "https://example.test/private/sensitive-route?token=never-export",
                    "coverage_state": "not_tested",
                    "testable": True,
                    "test_count": 0,
                    "reason_code": "no_matching_detection_request",
                    "reason": "Contains private route path and session material.",
                    "tested_methods": [],
                    "tested_parameters": [],
                    "authentication_contexts": ["attacker:unauthenticated"],
                    "discovery_sources": ["crawler"],
                    "relevant_module_gaps": [{
                        "module": "XSSModule", "reason_code": "module_import_failed",
                        "reason": "private details",
                    }],
                }],
                "assets_omitted": 3,
            },
            "coverage_gaps": [{
                "category": "module_execution",
                "reason": "module_failed",
                "name": "XSSModule",
                "detail": "https://example.test/private/path?token=not-exported",
            }],
        },
        "finding_intelligence_summary": {
            "discovery_observations": 1,
            "candidate_findings": 2,
            "verified_findings": 3,
            "total_canonical_findings": 6,
            "verified_semantics": "do-not-export-this-free-form-value",
        },
        "vulnerabilities": [{
            "name": "Input Validation",
            "severity": "Medium",
            "cwe": "CWE-20",
            "source_modules": ["SQLInjectionModule", "XSSModule"],
            "finding_state": "verified",
            "verification_status": "evidence_supported",
            "corroboration_confidence_adjustment": {
                "base_confidence": 0.70, "bonus": 0.04,
                "independent_source_count": 2, "applied": True,
                "reason": "independent_engine_evidence",
            },
            "correlation": {
                "status": "linked",
                "endpoint_type": "api_endpoint",
                "endpoint_locator": "https://example.test/private/route?secret=private",
                "application_asset_key": "secret-private-asset-key",
                "relationship_types": ["accepts_input", "contains_input"],
                "related_input_field_keys": ["field_email", "field_username"],
            },
            "verification": {
                "verification_status": "evidence_supported",
                "verification_mode": "offline_evidence_integrity",
                "active_verification_performed": False,
                "evidence_strength": "moderate",
                "evidence_level": "structured_observation",
                "observation_count": 2,
                "cross_engine_corroborated": True,
            },
            "evidence": {"method": "GET", "url": "https://example.test/private/route?secret=private"},
        }],
    }

    exported = _build_safe_export_bundle(scan, results, "completed")
    encoded = json.dumps(exported, ensure_ascii=False)
    finding = exported["findings"][0]

    assert exported["pipeline"]["status"] == "partial"
    assert exported["pipeline"]["stages"]["verification"]["status"] == "completed"
    assert exported["scan_coverage"]["module_states"]["XSSModule"] == "failed"
    assert exported["scan_coverage"]["module_registry"]["registered_count"] == 3
    assert exported["scan_coverage"]["module_registry"]["healthy"] is False
    assert exported["scan_coverage"]["module_registry"]["registered_modules"] == [
        "FingerprintModule", "SQLInjectionModule", "XSSModule"
    ]
    assert exported["scan_coverage"]["auto_enabled_modules"] == ["FingerprintModule"]
    assert exported["scan_coverage"]["asset_coverage"]["status"] == "partial"
    assert exported["scan_coverage"]["asset_coverage"]["counts"]["tested_input_fields"] == 1
    assert exported["scan_coverage"]["asset_coverage"]["assets"][0]["coverage_state"] == "not_tested"
    assert exported["scan_coverage"]["asset_coverage"]["assets"][0]["authentication_contexts"] == [
        "attacker:unauthenticated"
    ]
    assert exported["finding_intelligence_summary"] == {
        "discovery_observations": 1, "candidate_findings": 2,
        "verified_findings": 3, "total_canonical_findings": 6,
    }
    assert exported["scan_coverage"]["passive_observers"] == ["FingerprintModule"]
    assert exported["scan_coverage"]["module_registry"]["import_failures"] == [{
        "module": "BrokenEngine", "reason": "import_failed", "error_type": "ModuleNotFoundError"
    }]
    assert finding["source_modules"] == ["SQLInjectionModule", "XSSModule"]
    assert finding["finding_state"] == "verified"
    assert finding["corroboration_confidence_adjustment"]["bonus"] == 0.04
    assert finding["correlation"]["status"] == "linked"
    assert finding["correlation"]["relationship_types"] == ["accepts_input", "contains_input"]
    assert "endpoint_locator" not in finding["correlation"]
    assert finding["verification"]["active_verification_performed"] is False
    for secret in (
        "private/path", "secret-private-asset-key", "token=not-exported",
        "?secret=private", "private/secret", "never-export",
        "sensitive-route", "private-cookie-value", "do-not-export-this-free-form-value",
    ):
        assert secret not in encoded


def test_chromium_pdf_renderer_uses_private_tempfiles_and_validates_output(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace
    from urllib.parse import unquote, urlparse

    import importlib
    routes = importlib.import_module("scanner.main_routes")

    monkeypatch.setenv("CHROME_BIN", "/usr/bin/chromium")

    def fake_run(command, **kwargs):
        assert "--headless=new" in command
        assert "--no-sandbox" in command
        assert "--disable-background-networking" in command
        assert "--no-pdf-header-footer" in command
        assert kwargs["timeout"] == 60
        html_uri = next(item for item in command if item.startswith("file://"))
        html_path = Path(unquote(urlparse(html_uri).path))
        assert html_path.is_file()
        assert "secret-sample" in html_path.read_text(encoding="utf-8")
        output_arg = next(item for item in command if item.startswith("--print-to-pdf="))
        pdf_path = Path(output_arg.split("=", 1)[1])
        pdf_path.write_bytes(b"%PDF-1.7\\n" + (b"sample-pdf-content\\n" * 20))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(routes.subprocess, "run", fake_run)

    rendered = routes._render_report_pdf_with_chromium(
        "<!doctype html><html><body>secret-sample</body></html>"
    )

    assert rendered.startswith(b"%PDF-1.7")
    assert len(rendered) > 100


def test_chromium_pdf_renderer_rejects_missing_or_invalid_pdf_output(monkeypatch):
    from types import SimpleNamespace

    import pytest
    import importlib
    routes = importlib.import_module("scanner.main_routes")

    monkeypatch.setenv("CHROME_BIN", "/usr/bin/chromium")
    monkeypatch.setattr(
        routes.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    with pytest.raises(RuntimeError, match="without creating a PDF"):
        routes._render_report_pdf_with_chromium("<html><body>report</body></html>")
