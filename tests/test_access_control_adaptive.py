"""Tests for read-only cross-account authorization comparison."""

import logging
import re

from scanner.modules.AccessControlModule import AccessControlModule


class FakeResponse:
    status_code = 200

    def __init__(self, text):
        self.text = text


class FakeContext:
    def __init__(self, same_body=True):
        self.options = {
            "cookies": [{"name": "session", "value": "attacker-cookie"}],
            "victim_cookies": [{"name": "session", "value": "victim-cookie"}],
        }
        self.remaining_scan_seconds = 120
        self.shared = {
            "urls_found": {"https://app.example.test/api/objects/123"},
        }
        self.findings = []
        self.requests = []
        self.same_body = same_body

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, url):
        return url.startswith("https://app.example.test/")

    def make_scoped_session_request(self, session, method, url, **kwargs):
        self.requests.append((session.identity, method, url, kwargs))
        if self.same_body:
            body = "synthetic-user-record|" + ("x" * 300)
        elif session.identity == "attacker":
            body = "attacker synthetic record|" + ("a" * 300)
        else:
            body = "victim synthetic record|" + ("b" * 300)
        return FakeResponse(body)

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


class FakeSession:
    def __init__(self, identity):
        self.identity = identity


def _module(context):
    module = AccessControlModule.__new__(AccessControlModule)
    module.context = context
    module.logger = logging.getLogger("access-control-test")
    module.attacker_session = FakeSession("attacker")
    module.victim_session = None
    module.ignore_exts = (".css", ".js", ".png")
    module.suspicious_params = re.compile(
        r"id|user|profile|account|doc|file|order|ticket|invoice", re.I
    )
    module._build_session = lambda _cookies, role="primary", authentication_state=None: FakeSession("victim")
    return module


def test_two_distinct_test_accounts_compare_same_object_using_get_only():
    context = FakeContext(same_body=True)
    module = _module(context)

    module._verify_read_only_cross_account_access()

    summary = context.shared["access_control_comparison_summary"]
    assert summary["configured_test_accounts"] is True
    assert summary["endpoints_tested"] == 1
    assert summary["same_resource_access_candidates"] == 1
    assert len(context.findings) == 1
    assert context.findings[0]["cwe"] == "CWE-639"
    assert all(method == "GET" for _identity, method, _url, _kwargs in context.requests)
    assert all(kwargs["allow_redirects"] is False for _i, _m, _u, kwargs in context.requests)
    assert context.findings[0]["evidence"]["identifier_mutation_attempted"] is False


def test_different_account_content_is_not_mislabeled_as_idor():
    context = FakeContext(same_body=False)
    module = _module(context)

    module._verify_read_only_cross_account_access()

    assert context.shared["access_control_comparison_summary"]["same_resource_access_candidates"] == 0
    assert context.findings == []


def test_distinct_cookie_mappings_are_normalized_and_compared():
    assert AccessControlModule._normalize_cookie_records({
        "session": "abc",
        "csrf": "def",
    }) == [
        {"name": "session", "value": "abc"},
        {"name": "csrf", "value": "def"},
    ]
    assert AccessControlModule._normalize_cookie_records("session=abc") == ["session=abc"]
