"""Regression tests for application-derived, reflection-resistant parameter mining."""

from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from scanner.modules.ParameterMiningModule import ParameterMiningModule


class FakeResponse:
    def __init__(self, text, status=200, headers=None):
        self.text = text
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}


class FakeContext:
    def __init__(self, mode="hidden"):
        self.target_url = "https://app.example.test/api/accounts"
        self.options = {}
        self.remaining_scan_seconds = 300
        self.shared = {
            "urls_found": set(),
            "forms_found": [{
                "url": self.target_url,
                "method": "get",
                "inputs": [
                    {"name": "displayName", "in": "query"},
                    {"name": "رقم_الحساب", "in": "query"},
                ],
            }],
        }
        self.mode = mode
        self.findings = []
        self.calls = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, url):
        return url.startswith("https://app.example.test/")

    def add_vulnerability(self, **finding):
        self.findings.append(finding)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        values = parse_qs(urlparse(url).query)
        if not values:
            if self.mode == "reflection":
                return FakeResponse("<p>Echo: </p>")
            return FakeResponse("account feature disabled")
        parameter, values_for_parameter = next(iter(values.items()))
        value = values_for_parameter[0]
        if self.mode == "reflection":
            if parameter == "echo_id":
                return FakeResponse(f"<p>Echo: {value}</p>")
            return FakeResponse("<p>Echo: </p>")
        if parameter == "feature_id":
            return FakeResponse(f"<p>Account feature enabled: {value}</p>")
        return FakeResponse("account feature disabled")


def _module(context):
    module = ParameterMiningModule.__new__(ParameterMiningModule)
    module.context = context
    module.logger = SimpleNamespace(
        info=lambda *args, **kwargs: None,
        debug=lambda *args, **kwargs: None,
    )
    module.length_ratio = 0.05
    module._request_budget = 320
    module._request_count = 0
    import threading
    module._request_lock = threading.Lock()
    module._vocabulary_lock = threading.Lock()
    module._js_vocabulary = None
    return module


def test_candidate_names_are_derived_from_routes_and_form_vocabulary():
    context = FakeContext()
    module = _module(context)

    names = module._candidate_params_for_url(context.target_url)

    assert "accounts_id" in names
    assert "displayName" not in names
    assert "display_id" in names
    assert "name_role" in names
    assert "رقم_الحساب_id" in names


def test_reflection_only_change_is_not_treated_as_hidden_parameter():
    context = FakeContext(mode="reflection")
    module = _module(context)
    baseline = FakeResponse("<p>Echo: </p>")
    reflected = FakeResponse("<p>Echo: zzprobeA1</p>")

    assert module._meaningful_change(
        reflected, baseline, probe_value="zzprobeA1", probe_name="echo_id",
    ) is False


def test_equivalence_checks_response_content_not_only_equal_length():
    left = FakeResponse("RESULT: ALPHA")
    right = FakeResponse("RESULT: OMEGA")

    assert len(left.text) == len(right.text)
    assert ParameterMiningModule._equivalent(left, right) is False


def test_repeatable_server_side_change_is_detected_even_when_marker_is_echoed():
    context = FakeContext(mode="hidden")
    context.target_url = "https://app.example.test/api/feature"
    context.shared["forms_found"] = []
    module = _module(context)

    findings = module._mine_url(context.target_url)

    assert len(findings) == 1
    assert findings[0]["parameter"] == "feature_id"
    assert len(context.findings) == 1
    assert context.findings[0]["severity"] == "Info"
    assert context.findings[0]["evidence"]["discovery_source"] == (
        "application_derived_semantic_mining"
    )
    assert context.findings[0]["evidence"]["unknown_name_control_passed"] is True
    assert any("feature_id=" in url for url in context.shared["urls_found"])


def test_reflection_only_parameter_is_not_added_to_attack_surface():
    context = FakeContext(mode="reflection")
    context.target_url = "https://app.example.test/api/echo"
    context.shared["forms_found"] = []
    module = _module(context)

    findings = module._mine_url(context.target_url)

    assert findings == []
    assert context.findings == []
    assert context.shared["urls_found"] == set()
