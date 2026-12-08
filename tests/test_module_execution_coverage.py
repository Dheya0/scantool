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
        "protocol_coverage_gaps": 0,
        "surface_route_gaps": 0,
    }
    reasons = {(item["name"], item["reason"]) for item in report["coverage_gaps"]}
    assert ("UnknownModule", "module_not_registered") in reasons
    assert ("OptionalModule", "module_skipped") in reasons
    assert ("NotReachedModule", "not_started_before_scan_termination") in reasons
    assert report["auto_enabled_modules"][0]["name"] == "AdaptiveBehaviorModule"


class _RoutingContext:
    def __init__(self, protocols):
        self.shared = {"surface_routing_plan": {"detected_protocols": protocols}}

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)


def test_detected_graphql_surface_auto_schedules_read_only_security_module(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {"assessment_mode": "adaptive"}
    engine.context = _RoutingContext(["rest", "graphql"])
    graphql_module = type("GraphQLSecurityModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [], 5: []}

    added = engine._auto_route_surface_modules(
        {"GraphQLSecurityModule": graphql_module}, phases
    )

    assert added == ["GraphQLSecurityModule"]
    assert phases[4] == [graphql_module]
    assert engine._module_plan["scheduled_modules"] == ["GraphQLSecurityModule"]
    assert engine._module_plan["auto_enabled_modules"] == [{
        "name": "GraphQLSecurityModule",
        "reason": "surface_protocol_detected:graphql",
    }]


def test_surface_router_does_not_auto_enable_legacy_modules_in_unsafe_mode(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {"assessment_mode": "legacy_active"}
    engine.context = _RoutingContext(["graphql", "soap"])
    engine.oob_manager = type("OAST", (), {"enabled": True})()
    graphql_module = type("GraphQLSecurityModule", (), {"PHASE": 4})
    xxe_module = type("XXEModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [], 5: []}

    added = engine._auto_route_surface_modules({
        "GraphQLSecurityModule": graphql_module,
        "XXEModule": xxe_module,
    }, phases)

    assert added == []
    assert phases[4] == []
    assert engine._module_plan["scheduled_modules"] == []


def test_surface_router_skips_operator_selected_module_without_duplicate_scheduling(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {"assessment_mode": "adaptive"}
    engine.context = _RoutingContext(["graphql"])
    graphql_module = type("GraphQLSecurityModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [graphql_module], 5: []}
    engine._module_plan["scheduled_modules"] = ["GraphQLSecurityModule"]

    added = engine._auto_route_surface_modules(
        {"GraphQLSecurityModule": graphql_module}, phases
    )

    assert added == []
    assert phases[4] == [graphql_module]
    assert engine._module_plan["auto_enabled_modules"] == []


def test_soap_auto_route_requires_operator_owned_oast_configuration(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {"assessment_mode": "adaptive"}
    engine.context = _RoutingContext(["soap"])
    xxe_module = type("XXEModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [], 5: []}

    assert engine._auto_route_surface_modules({"XXEModule": xxe_module}, phases) == []
    assert phases[4] == []

    engine.oob_manager = type("OAST", (), {"enabled": True})()
    assert engine._auto_route_surface_modules({"XXEModule": xxe_module}, phases) == ["XXEModule"]
    assert phases[4] == [xxe_module]


def test_coverage_report_includes_protocol_and_unrouted_surface_gaps(monkeypatch):
    engine = _engine(monkeypatch)
    engine._module_plan["scheduled_modules"] = ["AdaptiveBehaviorModule"]
    engine._module_states = {"AdaptiveBehaviorModule": "completed"}
    engine.context = _RoutingContext(["rest", "grpc", "websocket"])
    engine.context.shared["surface_routing_plan"].update({
        "coverage_gaps": [{
            "surface": "grpc",
            "status": "metadata_parser_available_active_testing_not_implemented",
            "reason": "No active gRPC test adapter is enabled.",
        }],
        "routes": [{
            "surface": "http_api",
            "recommended_modules": ["SQLInjectionModuleV5", "AdaptiveBehaviorModule"],
            "execution_policy": "only_if_selected_in_scan_configuration",
        }],
    })

    report = engine._build_module_coverage_report()

    assert report["detected_protocols"] == ["rest", "grpc", "websocket"]
    assert report["counts"]["protocol_coverage_gaps"] == 1
    assert report["counts"]["surface_route_gaps"] == 1
    assert report["protocol_coverage_gaps"][0]["surface"] == "grpc"
    assert report["surface_route_gaps"][0]["missing_modules"] == ["SQLInjectionModuleV5"]
    assert report["module_execution_completeness"] == "complete"
    assert report["surface_coverage_completeness"] == "partial"
    assert report["overall_coverage_completeness"] == "partial"
    assert report["execution_completeness"] == "partial"
