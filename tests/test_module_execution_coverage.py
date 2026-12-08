"""Module execution outcomes must be explicit in the final scan coverage report."""

import logging
import threading

import pytest

import scanner.scanner_core as core
from scanner.scanner_core import EthicalSecurityScannerV7


def _engine(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.context = object()
    engine.logger = logging.getLogger("module-coverage-tests")
    engine._module_failures = []
    engine._module_states = {}
    engine._module_state_details = {}
    engine._module_plan = {
        "selected_modules": [],
        "scheduled_modules": [],
        "auto_enabled_modules": [],
        "passive_observers": [],
        "rejected_modules": [],
    }
    engine._module_lock = threading.Lock()
    engine._module_total = 1
    engine._check_if_aborted = lambda: False
    engine._record_runtime_error = lambda *_args: None
    return engine


class _PartialModule:
    def __init__(self, _context):
        pass

    def run(self):
        return {
            "module_status": "partial",
            "reason_code": "optional_backend_unavailable",
            "reason": "Optional analysis backend unavailable.",
        }


class _SkippedModule:
    def __init__(self, _context):
        pass

    def run(self):
        return {
            "module_status": "skipped",
            "reason_code": "not_configured",
            "reason": "Provider credentials are not configured.",
        }


class _FailedModule:
    def __init__(self, _context):
        pass

    def run(self):
        return {
            "module_status": "failed",
            "reason": "Explicit module failure.",
        }


class _NormalModule:
    def __init__(self, _context):
        pass

    def run(self):
        return None


def test_partial_module_outcome_is_not_misreported_as_completed(monkeypatch):
    engine = _engine(monkeypatch)

    assert engine._execute_module(_PartialModule) == "partial"
    assert engine._module_states["_PartialModule"] == "partial"
    assert "Optional analysis backend unavailable" in engine._module_state_details["_PartialModule"]
    assert engine._module_failures == []


def test_optional_module_skip_reason_is_preserved(monkeypatch):
    engine = _engine(monkeypatch)

    assert engine._execute_module(_SkippedModule) == "skipped"
    assert engine._module_states["_SkippedModule"] == "skipped"
    assert "Provider credentials" in engine._module_state_details["_SkippedModule"]


def test_explicit_failure_outcome_marks_module_failed(monkeypatch):
    engine = _engine(monkeypatch)

    assert engine._execute_module(_FailedModule) == "failed"
    assert engine._module_states["_FailedModule"] == "failed"
    assert engine._module_failures[0]["module"] == "_FailedModule"


def test_legacy_modules_returning_none_remain_compatible(monkeypatch):
    engine = _engine(monkeypatch)

    assert engine._execute_module(_NormalModule) == "completed"
    assert engine._module_states["_NormalModule"] == "completed"


def test_coverage_report_separates_rejected_skipped_and_unstarted_modules(monkeypatch):
    engine = _engine(monkeypatch)
    engine._module_plan = {
        "selected_modules": ["GoodModule", "OptionalModule", "UnknownModule"],
        "scheduled_modules": ["GoodModule", "OptionalModule", "NotReachedModule"],
        "auto_enabled_modules": [{"name": "AdaptiveBehaviorModule", "reason": "adaptive_discovery"}],
        "passive_observers": [{"name": "FingerprintModule", "source": "automatic"}],
        "rejected_modules": [{"name": "UnknownModule", "reason": "module_not_registered"}],
    }
    engine._module_states = {
        "GoodModule": "completed",
        "OptionalModule": "skipped",
    }
    engine._module_state_details = {"OptionalModule": "Provider is not configured."}

    report = engine._build_module_coverage_report()

    assert report["execution_completeness"] == "partial"
    assert report["counts"] == {
        "scheduled": 3,
        "completed": 1,
        "partial": 0,
        "skipped": 1,
        "failed": 0,
        "timed_out": 0,
        "unstarted": 1,
    }
    reasons = {(item["name"], item["reason"]) for item in report["coverage_gaps"]}
    assert ("UnknownModule", "module_not_registered") in reasons
    assert ("OptionalModule", "module_skipped") in reasons
    assert ("NotReachedModule", "not_started_before_scan_termination") in reasons
    assert report["auto_enabled_modules"][0]["name"] == "AdaptiveBehaviorModule"
