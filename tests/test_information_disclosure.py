"""Passive information disclosure regression tests (emails, keys, comments)."""

from types import SimpleNamespace

from scanner.modules.InformationDisclosureModule import InformationDisclosureModule

_DASH = '-' * 5


class FakeContext(SimpleNamespace):
    def __init__(self):
        super().__init__(findings=[])

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module():
    # Construct through the real __init__ so the production regexes are tested.
    return InformationDisclosureModule(FakeContext())


def _response(text, content_type="text/html"):
    return SimpleNamespace(
        text=text,
        url="https://app.example.test/page",
        headers={"Content-Type": content_type},
    )


def test_real_email_addresses_are_reported():
    module = _module()
    module.analyze_response(_response("<p>contact admin@company-site.test</p>"))
    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["name"] == "Email Address Exposure"
    assert finding["evidence"]["emails_found"] == ["admin@company-site.test"]


def test_retina_asset_filenames_are_not_emails():
    module = _module()
    module.analyze_response(_response(
        '<img src="/static/logo@2x.png"><link href="/static/icon@2x.webp">'
    ))
    assert module.context.findings == []


def test_placeholder_domains_are_ignored():
    module = _module()
    module.analyze_response(_response(
        "<p>mail user@example.com user@example.org user@example.net user@test.com</p>"
    ))
    assert module.context.findings == []


def test_private_key_blocks_of_every_common_family_are_detected():
    module = _module()
    for header in (
        "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
        "PRIVATE KEY",
    ):
        module.analyze_response(_response(f"const key = {_DASH}BEGIN {header}{_DASH};"))
    names = [f["name"] for f in module.context.findings]
    assert len(names) == 7, names
    for finding in module.context.findings:
        assert finding["severity"] == "High"
        assert finding["cwe"] == "CWE-312"
        assert finding["evidence"]["key_type"] == "Private Key Block"
        # The key header must be masked in evidence, never stored verbatim.
        assert "BEGIN" not in finding["evidence"]["masked_key"]


def test_private_key_findings_deduplicate_across_responses():
    module = _module()
    body = f"const key = {_DASH}BEGIN OPENSSH PRIVATE KEY{_DASH};"
    module.analyze_response(_response(body))
    module.analyze_response(_response(body))
    key_block_findings = [
        f for f in module.context.findings if f["evidence"]["key_type"] == "Private Key Block"
    ]
    assert len(key_block_findings) == 1


def test_api_key_patterns_still_match_and_deduplicate():
    module = _module()
    module.analyze_response(_response("var config = {api_key: 'a1b2c3d4e5f6g7h8i9j0'};"))
    module.analyze_response(_response("var config = {api_key: 'a1b2c3d4e5f6g7h8i9j0'};"))
    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["evidence"]["key_type"] == "Generic Secret/Token"
    assert finding["evidence"]["masked_key"].startswith("a1b2")


def test_sensitive_html_comment_reporting_unchanged():
    module = _module()
    module.analyze_response(_response("<!-- TODO: rotate the admin password before launch -->"))
    assert len(module.context.findings) == 1
    finding = module.context.findings[0]
    assert finding["name"] == "Sensitive Information in HTML Comment"
    assert finding["severity"] == "Low"
    assert finding["cwe"] == "CWE-615"
