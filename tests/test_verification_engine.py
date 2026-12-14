"""Tests for bounded active finding verification and its scope gates."""

from types import SimpleNamespace

from scanner.verification_engine import (
    ActiveVerificationEngine,
    normalize_verification_plan,
)


def _plan(url="https://app.example.test/search?q=7"):
    return {
        "strategy": "sql_boolean_pair",
        "url": url,
        "method": "GET",
        "input_location": "query",
        "parameter": "q",
        "baseline_value": "7",
        "query_params": {"q": "7", "category": "books", "session_token": "must-not-survive"},
    }


def _finding(key="finding-1"):
    return {
        "identity_key": key,
        "finding_id": "FND-" + key,
        "name": "Potential Boolean-Based SQL Injection",
        "severity": "Medium",
        "cwe": "CWE-89",
        "evidence": {
            "url": "https://app.example.test/search",
            "method": "GET",
            "parameter": "q",
            "input_location": "query",
            "payload_sent": "not-retained-by-verifier",
            "status_code": 200,
        },
        "source_modules": ["SQLInjectionModuleV5"],
    }


class _FakeContext:
    options = {}
    remaining_scan_seconds = 120

    def __init__(self, response_for_value, scope=True):
        self.response_for_value = response_for_value
        self.scope = scope
        self.calls = []

    def is_in_scope(self, _url):
        return self.scope

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        assert method == "GET"
        assert kwargs["allow_redirects"] is False
        assert kwargs["observe_passive"] is False
        params = kwargs["params"]
        value = params["q"]
        body = self.response_for_value(value, len(self.calls))
        if body is None:
            return None
        return SimpleNamespace(
            status_code=200,
            text=body,
            headers={"Content-Type": "text/html; charset=utf-8"},
        )


def _run(response_for_value, plan=None, context_options=None, url=None):
    context = _FakeContext(response_for_value)
    if context_options is not None:
        context.options = context_options
    finding = _finding()
    configured_plan = plan or _plan(url=url or "https://app.example.test/search?q=7")
    engine = ActiveVerificationEngine(context, {finding["identity_key"]: [configured_plan]})
    summary = engine.run([finding])
    return context, finding, summary


def test_plan_keeps_query_values_transient_and_removes_sensitive_parameters():
    plan = normalize_verification_plan(_plan())

    assert plan is not None
    assert plan["url"] == "https://app.example.test/search"
    assert plan["query_params"] == {"q": "7", "category": "books"}
    assert "session_token" not in plan["query_params"]
    assert plan["method"] == "GET"


def test_plan_rejects_non_get_methods_sensitive_inputs_and_untrusted_authorities():
    post_plan = {**_plan(), "method": "POST"}
    secret_plan = {**_plan(), "parameter": "access_token"}
    credential_url = {**_plan(), "url": "https://user:pass@app.example.test/search"}

    assert normalize_verification_plan(post_plan) is None
    assert normalize_verification_plan(secret_plan) is None
    assert normalize_verification_plan(credential_url) is None


def test_sql_boolean_pair_is_verified_only_after_repeatable_differential_proof():
    def respond(value, _call_number):
        if " AND " in value:
            predicate = value.rsplit(" AND ", 1)[-1].split("=", 1)
            if len(predicate) == 2 and predicate[0] != predicate[1]:
                return "No records"
        return "Records: alpha, beta, gamma"

    context, finding, summary = _run(respond)

    assert finding["verification_status"] == "verified"
    assert finding["verification"]["verification_status"] == "verified"
    assert finding["verification"]["active_verification_performed"] is True
    assert len(finding["verification"]["attempts"]) == 5
    assert summary["verified"] == 1
    assert summary["requests_sent"] == 5
    assert len(context.calls) == 5
    assert all(call[2]["timeout"] == 8 for call in context.calls)


def test_sql_boolean_pair_is_rejected_when_both_predicates_are_stably_identical():
    def respond(_value, _call_number):
        return "Records: alpha, beta, gamma"

    _context, finding, summary = _run(respond)

    assert finding["verification_status"] == "rejected"
    assert finding["verification"]["reason_code"] == "boolean_pair_did_not_change_response"
    assert summary["rejected"] == 1


def test_unstable_repeat_response_is_inconclusive_not_rejected():
    def respond(value, call_number):
        if " AND " in value:
            predicate = value.rsplit(" AND ", 1)[-1].split("=", 1)
            if len(predicate) == 2 and predicate[0] != predicate[1]:
                return "No records" if call_number == 3 else "Intermittent response"
        return "Records: alpha, beta, gamma"

    _context, finding, summary = _run(respond)

    assert finding["verification_status"] == "inconclusive"
    assert summary["inconclusive"] == 1


def test_policy_blocked_critical_or_stateful_route_is_not_tested_without_request():
    context, finding, summary = _run(
        lambda _value, _call_number: "must-not-be-requested",
        url="https://app.example.test/admin/delete",
    )

    assert finding["verification_status"] == "not_tested"
    assert finding["verification"]["reason_code"] == (
        "critical_route_requires_exact_path_approval"
    )
    assert context.calls == []
    assert summary["requests_sent"] == 0


def test_unknown_route_without_read_only_contract_is_not_tested():
    context, finding, summary = _run(
        lambda _value, _call_number: "must-not-be-requested",
        url="https://app.example.test/catalog/browse",
    )

    assert finding["verification_status"] == "not_tested"
    assert finding["verification"]["reason_code"] == (
        "read_only_endpoint_contract_not_established"
    )
    assert context.calls == []
    assert summary["not_tested"] == 1


def test_disabled_active_verification_is_reported_without_sending_requests():
    context, finding, summary = _run(
        lambda _value, _call_number: "must-not-be-requested",
        context_options={"active_verification_enabled": False},
    )

    assert finding["verification_status"] == "not_tested"
    assert finding["verification"]["reason_code"] == "active_verification_disabled"
    assert context.calls == []
    assert summary["active_verification_performed"] is False


def test_missing_safe_plan_remains_candidate_not_false_verified():
    context = _FakeContext(lambda _value, _call_number: "must-not-be-requested")
    finding = _finding()
    summary = ActiveVerificationEngine(context, {}).run([finding])

    assert finding["verification_status"] == "candidate"
    assert finding["verification"]["reason_code"] == "no_registered_safe_verification_plan"
    assert context.calls == []
    assert summary["candidate"] == 1


def test_scanner_keeps_verification_plan_out_of_persisted_finding(monkeypatch):
    import logging
    import threading

    import scanner.scanner_core as core
    from scanner.scanner_core import EthicalSecurityScannerV7

    monkeypatch.setattr(core, "redis_client", None)
    scanner = object.__new__(EthicalSecurityScannerV7)
    scanner.vulnerability_lock = threading.Lock()
    scanner.results = {"vulnerabilities": [], "risk_score": 0}
    scanner.logger = logging.getLogger("verification-plan-test")
    scanner._module_states = {}

    scanner.add_vulnerability(
        name="Potential Boolean SQL Injection",
        severity="Medium",
        description="A read-only differential candidate.",
        cwe="CWE-89",
        remediation="Use parameterized queries.",
        evidence={
            "url": "https://app.example.test/search",
            "method": "GET",
            "parameter": "q",
            "input_location": "query",
            "payload_sent": "a-safe-probe",
            "status_code": 200,
        },
        source_module="SQLInjectionModuleV5",
        verification_plan=_plan(),
    )

    finding = scanner.results["vulnerabilities"][0]
    assert scanner._verification_plans
    assert "verification_plan" not in finding
    assert "baseline_value" not in str(finding)
    assert "session_token" not in str(finding)


def test_out_of_scope_endpoint_is_not_tested_and_sends_no_request():
    context = _FakeContext(
        lambda _value, _call_number: "must-not-be-requested",
        scope=False,
    )
    finding = _finding()
    summary = ActiveVerificationEngine(
        context, {finding["identity_key"]: [_plan()]}
    ).run([finding])

    assert finding["verification_status"] == "not_tested"
    assert finding["verification"]["reason_code"] == "target_outside_approved_scope"
    assert context.calls == []
    assert summary["requests_sent"] == 0


def test_findings_beyond_bounded_verification_window_are_explicitly_not_tested():
    context = _FakeContext(
        lambda _value, _call_number: "must-not-be-requested"
    )
    findings = [_finding(f"finding-{index}") for index in range(41)]
    summary = ActiveVerificationEngine(context, {}).run(findings)

    assert all(
        finding.get("verification_status") in {
            "candidate", "verified", "rejected", "inconclusive", "not_tested"
        }
        for finding in findings
    )
    assert sum(
        finding["verification_status"] == "not_tested"
        for finding in findings
    ) == 1
    assert findings[-1]["verification"]["reason_code"] == (
        "verification_finding_limit_reached"
    )
    assert summary["findings_considered"] == 41
    assert summary["candidate"] == 40
    assert summary["not_tested"] == 1
    assert context.calls == []


def test_identical_endpoint_parameter_plans_reuse_one_active_retest():
    context = _FakeContext(
        lambda value, _call_number: (
            "No records"
            if " AND " in value
            and value.rsplit(" AND ", 1)[-1].split("=", 1)[0]
            != value.rsplit(" AND ", 1)[-1].split("=", 1)[1]
            else "Records: alpha, beta, gamma"
        )
    )
    first = _finding("finding-1")
    second = _finding("finding-2")
    plan = _plan()
    summary = ActiveVerificationEngine(
        context,
        {
            first["identity_key"]: [plan],
            second["identity_key"]: [plan],
        },
    ).run([first, second])

    assert first["verification_status"] == "verified"
    assert second["verification_status"] == "verified"
    assert second["verification"]["verification_reused"] is True
    assert second["verification"]["reused_from_finding_id"] == first["finding_id"]
    assert len(context.calls) == 5
    assert summary["requests_sent"] == 5
    assert summary["verification_reused_count"] == 1


def test_attempt_records_store_hashes_and_references_not_probe_values():
    def respond(value, _call_number):
        return "No records" if value.endswith("x") else "Records: alpha"

    _context, finding, _summary = _run(respond)
    encoded = str(finding["verification"])

    assert "VRQ-" in encoded
    assert "RSP-" in encoded
    assert "AND" not in encoded
    assert "baseline_value" not in encoded
    assert "session_token" not in encoded
