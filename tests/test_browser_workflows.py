"""Tests for passive, multi-step browser workflow reconstruction."""

from scanner.modules.BrowserWorkflowAnalysisModule import BrowserWorkflowAnalysisModule


class WorkflowContext:
    def __init__(self, observations, transitions=None, forms=None):
        self.data = {
            "browser_network_observations": observations,
            "browser_dom_transitions": transitions or [],
            "forms_found": forms or [],
        }
        self.transient_cleared = False
        self.options = {}

    def get_shared_data(self, key, default=None):
        return self.data.get(key, default)

    def set_shared_data(self, key, value):
        self.data[key] = value

    def clear_browser_replay_forms(self):
        self.transient_cleared = True


def make_module(context):
    module = BrowserWorkflowAnalysisModule.__new__(BrowserWorkflowAnalysisModule)
    module.context = context
    module.logger = __import__("logging").getLogger("workflow-analysis-tests")
    return module


def observation(index, method, url, status, **extra):
    record = {
        "sequence_index": index,
        "timestamp": float(index),
        "source_page": "https://app.example.test/dashboard",
        "url": url,
        "method": method,
        "resource_type": "Fetch",
        "initiator_type": "script",
        "frame_id": "main-frame",
        "loader_id": "dashboard-loader",
        "response_status": status,
        "response_mime_type": "application/json",
        "failed": False,
    }
    record.update(extra)
    return record


def test_reconstructs_document_scoped_multi_step_flow_and_marks_order_not_causality():
    context = WorkflowContext([
        observation(3, "GET", "https://app.example.test/api/alerts", 200),
        observation(1, "GET", "https://app.example.test/api/profile", 200),
        observation(2, "POST", "https://app.example.test/api/preferences", 204),
    ], transitions=[{
        "url": "https://app.example.test/dashboard",
        "changed_features": ["element_count", "visible_text_sha256"],
    }], forms=[{
        "source": "browser_network",
        "url": "https://app.example.test/api/preferences",
        "method": "post",
        "source_page": "https://app.example.test/dashboard",
        "inputs": [{"name": "theme", "type": "api_json"}],
        "values_redacted": True,
    }])

    make_module(context).run()

    summary = context.data["browser_workflow_summary"]
    graph = context.data["browser_workflow_graph"]
    assert summary["flow_count"] == 1
    assert summary["observed_steps"] == 3
    assert summary["state_changing_endpoints"] == 1
    assert summary["state_changing_requests_executed_by_analyzer"] == 0
    assert summary["dom_transition_pages"] == 1

    flow = graph["flows"][0]
    assert [step["endpoint"] for step in flow["steps"]] == [
        "/api/profile", "/api/preferences", "/api/alerts"
    ]
    assert all(edge["relationship"] == "observed_order_only" for edge in graph["edges"])
    assert all(edge["causality_proven"] is False for edge in graph["edges"])
    assert flow["causality_proven"] is False
    assert graph["state_changing_endpoints"] == ["POST /api/preferences"]
    assert graph["browser_forms"][0]["input_names"] == ["theme"]
    assert context.transient_cleared is True


def test_aggregates_endpoint_status_variation_as_review_clue_not_a_vulnerability():
    context = WorkflowContext([
        observation(1, "GET", "https://app.example.test/api/profile", 200),
        observation(2, "GET", "https://app.example.test/api/profile", 403),
    ])
    make_module(context).run()

    graph = context.data["browser_workflow_graph"]
    assert len(graph["response_variations"]) == 1
    assert graph["response_variations"][0]["statuses"] == [200, 403]
    assert graph["response_variations"][0]["confirmed_vulnerability"] is False
    assert "vulnerabilities" not in context.data


def test_separates_different_document_loaders_into_distinct_flows():
    first = observation(1, "GET", "https://app.example.test/api/a", 200)
    second = observation(2, "GET", "https://app.example.test/api/b", 200, loader_id="new-loader")
    context = WorkflowContext([first, second])
    make_module(context).run()

    assert context.data["browser_workflow_summary"]["flow_count"] == 2


def test_endpoint_paths_normalize_long_numeric_and_uuid_identifiers():
    assert BrowserWorkflowAnalysisModule._route(
        "https://app.example.test/api/users/123456/orders/550e8400-e29b-41d4-a716-446655440000"
    ) == "/api/users/<id>/orders/<id>"


def test_empty_browser_observations_still_clear_transient_replay_data():
    context = WorkflowContext([])
    make_module(context).run()

    assert context.data["browser_workflow_summary"]["flow_count"] == 0
    assert context.transient_cleared is True
