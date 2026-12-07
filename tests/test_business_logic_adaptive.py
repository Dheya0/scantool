"""Tests for business invariant reasoning without workflow execution."""

import json
import logging

from scanner.modules.BusinessLogicModule import BusinessLogicModule


class FakeContext:
    def __init__(self, workflow_dir):
        self.target_url = "https://app.example.test/"
        self.options = {"workflow_dir": str(workflow_dir)}
        self.shared = {}
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def test_workflow_invariants_are_inferred_without_running_mutating_steps(tmp_path):
    workflow = {
        "name": "Synthetic Transfer Workflow",
        "auth_flow": {
            "steps": [{
                "step_id": "login",
                "request": {
                    "method": "POST",
                    "path": "/api/login",
                    "json_body": {"username": "test-user"},
                },
            }],
        },
        "steps": [{
            "step_id": "confirm",
            "request": {
                "method": "POST",
                "path": "/api/transfer/confirm",
                "json_body": {
                    "from_account": "synthetic-attacker-account",
                    "to_account": "synthetic-destination",
                    "amount": 10,
                    "status": "pending",
                },
            },
        }],
        "test_cases": [{
            "name": "Negative Amount Transfer",
            "target_step": "confirm",
            "mutations": {"amount": [-10]},
            "prerequisites": ["login"],
            "assertion": {"type": "status_code_is", "value": "400"},
        }],
    }
    (tmp_path / "transfer.json").write_text(
        json.dumps(workflow), encoding="utf-8"
    )

    context = FakeContext(tmp_path)
    module = BusinessLogicModule.__new__(BusinessLogicModule)
    module.context = context
    module.logger = logging.getLogger("business-logic-adaptive-test")

    module._inventory_workflows_without_execution()

    inventory = context.shared["business_logic_workflow_inventory"]
    assert len(inventory) == 1
    item = inventory[0]
    assert item["contains_auth_flow"] is True
    assert item["contains_state_changing_steps"] is True
    assert item["execution_attempted"] is False
    assert "price_and_amount_integrity" in item["business_invariants_detected"]
    assert "object_ownership_and_authorization" in item["business_invariants_detected"]
    assert "workflow_state_transitions" in item["business_invariants_detected"]
    assert item["test_cases"][0]["mutated_fields"] == ["amount"]
    assert context.findings
    evidence = context.findings[0]["evidence"]
    assert evidence["workflow_execution_attempted"] is False
    assert evidence["state_change_attempted"] is False
