"""Module execution outcomes must be explicit in the final scan coverage report."""

import logging
import threading

import pytest

import scanner.scanner_core as core
from scanner.engine_contracts import initialize_pipeline, record_pipeline_stage
from scanner.scanner_core import EthicalSecurityScannerV7


def _engine(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.results = {"vulnerabilities": [], "risk_score": 0, "scan_stats": {}}
    engine.context = object()
    engine.target_url = "https://app.example.test/"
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
    # Unit tests call graph planning directly; model the production prerequisite
    # that discovery has already reached a usable terminal state.
    initialize_pipeline(engine.results)
    record_pipeline_stage(
        engine.results, "discovery", "completed", {"test_fixture": True}
    )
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
        "cached": 0,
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

    def set_shared_data(self, key, value):
        self.shared[key] = value



def test_openapi_contract_module_is_scheduled_in_non_adaptive_profiles(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {"assessment_mode": "legacy_active"}
    engine.context = _RoutingContext([])
    engine.context.shared["forms_found"] = [{
        "source": "openapi",
        "api_contract": {"kind": "openapi", "operation_id": "readRecord"},
    }]
    api_module = type("APIContractSecurityModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [], 5: []}

    added = engine._auto_route_surface_modules(
        {"APIContractSecurityModule": api_module}, phases
    )

    assert added == ["APIContractSecurityModule"]
    assert phases[4] == [api_module]
    assert engine._module_plan["scheduled_modules"] == ["APIContractSecurityModule"]
    assert engine._module_plan["auto_enabled_modules"] == [{
        "name": "APIContractSecurityModule",
        "reason": "openapi_contract_inventory_available:read_only_api_assessment",
    }]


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


def test_unchanged_surface_memory_is_advisory_and_never_skips_detection_modules(monkeypatch):
    import scanner.site_intelligence as site_intelligence
    from datetime import datetime, timedelta, timezone

    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
        "site_scan_cache_hours": 24,
    }
    engine.context = _RoutingContext(["rest"])
    engine._module_plan["scheduled_modules"] = [
        "UniversalCrawlerModule", "UniversalApplicationSurfaceModule"
    ]
    engine._module_states.update({
        "UniversalCrawlerModule": "completed",
        "UniversalApplicationSurfaceModule": "completed",
    })
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "same-surface",
        "module_memories": {
            "CachedModule": {
                "result_state": "completed",
                "target_fingerprint": "same-surface",
                "next_review_at": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(),
            },
            "DueModule": {
                "result_state": "completed",
                "target_fingerprint": "same-surface",
                "next_review_at": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            },
        },
        "asset_fingerprints": {},
    }
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "same-surface", "nodes": [],
        "completeness": {"complete": True, "omitted": {}},
    })
    cached_class = type("CachedModule", (), {"PHASE": 4})
    due_class = type("DueModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [cached_class, due_class], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["mode"] == "unchanged_surface_revalidation"
    assert plan["cached_modules"] == []
    assert plan["recent_module_memory_candidates"] == ["CachedModule"]
    assert plan["modules_due"] == ["CachedModule", "DueModule"]
    assert phases[4] == [cached_class, due_class]
    assert plan["module_result_reuse_enabled"] is False
    assert "CachedModule" not in engine._module_states

def test_surface_change_or_explicit_full_scan_never_uses_cached_modules(monkeypatch):
    import scanner.site_intelligence as site_intelligence
    from datetime import datetime, timedelta, timezone

    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
        "site_force_full_scan": True,
        "site_scan_cache_hours": 24,
    }
    engine.context = _RoutingContext(["rest"])
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "old-surface",
        "module_memories": {
            "CachedModule": {
                "result_state": "completed",
                "target_fingerprint": "old-surface",
                "next_review_at": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(),
            },
        },
        "asset_fingerprints": {},
    }
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "new-surface", "nodes": [],
        "completeness": {"complete": True, "omitted": {}},
    })
    cached_class = type("CachedModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [cached_class], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["mode"] == "forced_full_scan"
    assert phases[4] == [cached_class]
    assert "CachedModule" not in engine._module_states


def test_recent_memory_candidate_is_not_counted_as_executed_coverage(monkeypatch):
    engine = _engine(monkeypatch)
    engine._module_plan["scheduled_modules"] = ["CachedModule"]
    engine._module_states = {}
    engine.context = _RoutingContext(["rest"])
    engine.context.shared["surface_routing_plan"] = {
        "detected_protocols": ["rest"],
        "coverage_gaps": [],
        "routes": [],
    }
    engine.context.shared["site_delta_plan"] = {
        "mode": "unchanged_surface_revalidation",
        "cached_modules": [],
        "recent_module_memory_candidates": ["CachedModule"],
        "modules_due": ["CachedModule"],
        "module_result_reuse_enabled": False,
    }

    report = engine._build_module_coverage_report()

    assert report["counts"]["cached"] == 0
    assert report["counts"]["unstarted"] == 1
    assert report["module_execution_completeness"] == "partial"
    assert report["delta_plan"]["module_result_reuse_enabled"] is False
    assert any(
        gap.get("reason") == "not_started_before_scan_termination"
        and gap.get("name") == "CachedModule"
        for gap in report["coverage_gaps"]
    )

def test_authentication_context_and_business_state_modules_bypass_cache(monkeypatch):
    import scanner.site_intelligence as site_intelligence
    from datetime import datetime, timedelta, timezone

    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
        "cookies": {"session": "ephemeral-secret"},
    }
    engine.context = _RoutingContext(["rest"])
    fresh_memory = {
        "result_state": "completed",
        "target_fingerprint": "same-surface",
        "next_review_at": (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(),
    }
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "same-surface",
        "module_memories": {
            "CachedModule": fresh_memory,
            "BusinessLogicModule": fresh_memory,
        },
        "asset_fingerprints": {},
    }
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "same-surface", "nodes": [],
        "completeness": {"complete": True, "omitted": {}},
    })
    cached_class = type("CachedModule", (), {"PHASE": 4})
    business_class = type("BusinessLogicModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [cached_class, business_class], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["mode"] == "authenticated_full_scan"
    assert phases[4] == [cached_class, business_class]
    assert engine._module_states == {}


def test_current_ttl_setting_can_force_earlier_revalidation_from_last_execution(monkeypatch):
    import scanner.site_intelligence as site_intelligence
    from datetime import datetime, timedelta, timezone

    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
        "site_scan_cache_hours": 6,
    }
    engine.context = _RoutingContext(["rest"])
    engine._module_plan["scheduled_modules"] = [
        "UniversalCrawlerModule", "UniversalApplicationSurfaceModule"
    ]
    engine._module_states.update({
        "UniversalCrawlerModule": "completed",
        "UniversalApplicationSurfaceModule": "completed",
    })
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "same-surface",
        "module_memories": {
            "CachedModule": {
                "result_state": "completed",
                "target_fingerprint": "same-surface",
                "last_tested_at": (datetime.now(timezone.utc) - timedelta(hours=8)).isoformat(),
                "next_review_at": (datetime.now(timezone.utc) + timedelta(hours=16)).isoformat(),
            },
        },
        "asset_fingerprints": {},
    }
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "same-surface", "nodes": [],
        "completeness": {"complete": True, "omitted": {}},
    })
    cached_class = type("CachedModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [cached_class], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["cached_modules"] == []
    assert plan["modules_due"] == ["CachedModule"]
    assert phases[4] == [cached_class]


def test_incomplete_graph_disables_delta_cache_even_when_discovery_modules_complete(monkeypatch):
    import scanner.site_intelligence as site_intelligence

    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
    }
    engine.context = _RoutingContext(["rest"])
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "same-surface",
        "module_memories": {
            "CachedModule": {
                "result_state": "completed",
                "target_fingerprint": "same-surface",
            },
        },
        "asset_fingerprints": {},
    }
    engine._module_plan["scheduled_modules"] = [
        "UniversalCrawlerModule", "UniversalApplicationSurfaceModule"
    ]
    engine._module_states = {
        "UniversalCrawlerModule": "completed",
        "UniversalApplicationSurfaceModule": "completed",
    }
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "same-surface",
        "nodes": [],
        "completeness": {
            "complete": False,
            "limits": {"max_nodes": 1, "max_edges": 1},
            "omitted": {"nodes_omitted": 1, "edges_omitted": 0, "edges_missing_endpoint": 0},
        },
    })
    cached_module = type("CachedModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [cached_module], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["mode"] == "graph_incomplete_full_scan"
    assert plan["cached_modules"] == []
    assert phases[4] == [cached_module]
    assert engine._module_states.get("CachedModule") != "cached"


def test_incomplete_surface_discovery_disables_delta_cache(monkeypatch):
    engine = _engine(monkeypatch)
    engine.options = {
        "assessment_mode": "adaptive",
        "site_intelligence_enabled": True,
    }
    engine.context = _RoutingContext(["rest"])
    engine._site_baseline = {
        "exists": True,
        "previous_graph_fingerprint": "same-surface",
        "module_memories": {},
        "asset_fingerprints": {},
    }
    engine._module_plan["scheduled_modules"] = [
        "UniversalCrawlerModule", "UniversalApplicationSurfaceModule"
    ]
    engine._module_states = {
        "UniversalCrawlerModule": "completed",
        "UniversalApplicationSurfaceModule": "failed",
    }
    import scanner.site_intelligence as site_intelligence
    monkeypatch.setattr(site_intelligence, "build_application_graph", lambda *_args: {
        "fingerprint": "same-surface", "nodes": [],
        "completeness": {"complete": True, "omitted": {}},
    })
    protected_module = type("ProtectedModule", (), {"PHASE": 4})
    phases = {1: [], 2: [], 3: [], 4: [protected_module], 5: []}

    plan = engine._plan_site_delta_scan(phases)

    assert plan["mode"] == "discovery_incomplete_full_scan"
    assert phases[4] == [protected_module]
    assert engine._module_states.get("ProtectedModule") != "cached"



def test_module_registry_import_failure_is_visible_in_coverage_report(monkeypatch):
    engine = _engine(monkeypatch)
    engine._module_plan = {
        "selected_modules": ["UnavailableModule"],
        "scheduled_modules": [],
        "auto_enabled_modules": [],
        "passive_observers": [],
        "rejected_modules": [{
            "name": "UnavailableModule",
            "reason": "module_import_failed",
            "error_type": "ModuleNotFoundError",
        }],
        "module_registry": {
            "registered_count": 30,
            "registered_modules": ["AvailableModule"],
            "import_failures": [{
                "module": "UnavailableModule",
                "error_type": "ModuleNotFoundError",
                "reason": "import_failed",
            }],
            "healthy": False,
        },
    }

    report = engine._build_module_coverage_report()

    assert report["module_registry"]["healthy"] is False
    assert report["module_registry"]["import_failures"][0]["module"] == "UnavailableModule"
    assert report["module_execution_completeness"] == "partial"
    assert any(
        gap.get("reason") == "module_import_failed"
        and gap.get("name") == "UnavailableModule"
        for gap in report["coverage_gaps"]
    )

class _UnresponsiveFuture:
    def __init__(self):
        self.result_called = False

    def cancel(self):
        return False

    def cancelled(self):
        return False

    def done(self):
        return False

    def result(self):
        self.result_called = True
        raise AssertionError("The scheduler must not wait on an unresponsive future.")


def test_scheduler_bounds_stop_wait_and_marks_unresponsive_module_timed_out(monkeypatch):
    engine = _engine(monkeypatch)
    engine._cancel_event = threading.Event()
    engine._force_worker_exit = False
    engine._fatal_error = None
    engine.remaining_scan_seconds = lambda: 0
    engine._check_resource_time_budget = lambda: None
    engine._update_progress = lambda *_args: None
    monkeypatch.setenv("SCAN_MODULE_STOP_GRACE_SECONDS", "0")

    future = _UnresponsiveFuture()

    class _Executor:
        def submit(self, *_args):
            return future

    monkeypatch.setattr(
        core,
        "wait",
        lambda pending, timeout=None, **_kwargs: (set(), set(pending)),
    )

    class StuckModule:
        def __init__(self, _context):
            pass

        def run(self):
            raise AssertionError("The fake executor must not execute module code.")

    engine._run_parallel_phase(_Executor(), [StuckModule], "Detection", 10)

    assert engine._force_worker_exit is True
    assert engine._cancel_event.is_set()
    assert engine._module_states["StuckModule"] == "timed_out"
    assert engine._module_execution_records["StuckModule"]["reason_code"] == (
        "module_unresponsive_after_cancel"
    )
    assert engine._module_failures[0]["reason_code"] == "module_unresponsive_after_cancel"
    assert future.result_called is False

def test_scheduler_rechecks_future_that_finishes_at_stop_grace_boundary(monkeypatch):
    engine = _engine(monkeypatch)
    engine._cancel_event = threading.Event()
    engine._force_worker_exit = False
    engine._fatal_error = None
    engine.remaining_scan_seconds = lambda: 0
    engine._check_resource_time_budget = lambda: None
    engine._update_progress = lambda *_args: None

    class _BoundaryFuture:
        finished = False

        def cancel(self):
            return False

        def cancelled(self):
            return False

        def done(self):
            return self.finished

        def result(self):
            return None

    future = _BoundaryFuture()

    class _Executor:
        def submit(self, _callable, module_class, _origin_stage):
            engine._record_module_state(
                module_class.__name__,
                "completed",
                "Module completed at the cancellation grace boundary.",
                reason_code="module_completed",
            )
            return future

    def finish_at_boundary(pending, timeout=None, **_kwargs):
        future.finished = True
        return set(), set(pending)

    monkeypatch.setattr(core, "wait", finish_at_boundary)

    class JustFinishedModule:
        def __init__(self, _context):
            pass

        def run(self):
            return None

    engine._run_parallel_phase(
        _Executor(), [JustFinishedModule], "Detection", 10
    )

    assert future.done()
    assert engine._module_states["JustFinishedModule"] == "completed"
    assert engine._force_worker_exit is False
    assert engine._module_failures == []

def test_late_finding_from_timed_out_module_is_discarded(monkeypatch):
    engine = _engine(monkeypatch)
    engine.vulnerability_lock = threading.Lock()
    engine._module_states["StuckModule"] = "timed_out"

    result = engine.add_vulnerability(
        name="Late result",
        severity="High",
        description="This result arrived after the module stop deadline.",
        cwe="CWE-79",
        remediation="Not applicable to this lifecycle test.",
        evidence={
            "url": "https://app.example.test/search",
            "parameter": "q",
            "payload_sent": "test-marker",
            "response_marker": "test-marker",
            "reflected": True,
        },
        source_module="StuckModule",
        source_stage="detection",
    )

    assert result is None
    assert engine.results["vulnerabilities"] == []
    assert engine.results["risk_score"] == 0

