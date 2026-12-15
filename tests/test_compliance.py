"""Regression tests for the standards compliance mapping layer."""

from scanner.compliance import (
    OWASP_2021_CATEGORIES,
    WSTG_CHAPTERS,
    build_compliance_summary,
    classify_finding,
    normalize_cwe,
)


def test_normalize_cwe_accepts_common_input_shapes():
    assert normalize_cwe("CWE-79") == "CWE-79"
    assert normalize_cwe("cwe-89") == "CWE-89"
    assert normalize_cwe(79) == "CWE-79"
    assert normalize_cwe("79") == "CWE-79"
    assert normalize_cwe("  CWE-918 ") == "CWE-918"
    assert normalize_cwe("") is None
    assert normalize_cwe(None) is None
    assert normalize_cwe("CWE-not-a-number") is None
    assert normalize_cwe("CWE-" + "9" * 8) is None


def test_cwe_classification_prefers_the_finding_cwe():
    classification = classify_finding({
        "name": "Reflected Input Candidate",
        "cwe": "CWE-89",
    })

    assert classification["mapped_by"] == "cwe"
    assert classification["cwe"] == "CWE-89"
    assert classification["owasp_2021"]["code"] == "A03"
    assert classification["owasp_2021"]["id"] == "A03:2021"
    assert {"id": "WSTG-INPV"} in [
        {"id": chapter["id"]} for chapter in classification["wstg"]
    ]


def test_family_fallback_classifies_findings_without_a_cwe():
    classification = classify_finding({
        "name": "SQL Injection (Error-Based)",
        "cwe": None,
    })

    assert classification["mapped_by"] == "family"
    assert classification["cwe"] == "CWE-89"
    assert classification["owasp_2021"]["code"] == "A03"


def test_family_fallback_never_overrides_an_unknown_cwe_with_a_wrong_one():
    classification = classify_finding({
        "name": "SQL Injection (Error-Based)",
        "cwe": "CWE-99999",
    })

    # CWE غير المعروف يُحتفظ به كما هو، والتصنيف بالعائلة يبقى صحيحاً.
    assert classification["cwe"] == "CWE-99999"
    assert classification["mapped_by"] == "family"
    assert classification["owasp_2021"]["code"] == "A03"


def test_unclassifiable_finding_is_reported_as_unmapped():
    classification = classify_finding({"name": "Something completely unknown", "cwe": None})

    assert classification["mapped_by"] == "none"
    assert classification["owasp_2021"] is None
    assert classification["wstg"] == []


def test_key_scanner_families_map_to_expected_categories():
    cases = {
        "Cross-Site Scripting (Reflected)": "A03",
        "Command Injection (Time-Based Blind)": "A03",
        "Server-Side Request Forgery (HTTP)": "A10",
        "XXE Injection": "A05",
        "Open Redirect": "A01",
        "Missing HttpOnly Flag on Session Cookie": "A05",
        "TLS Certificate Expired": "A02",
        "Outdated jQuery Component (CVE-2020-11022)": "A06",
        "Verbose Error Page Exposes Stack Trace": "A04",
    }
    for name, expected_code in cases.items():
        classification = classify_finding({"name": name})
        assert classification["owasp_2021"]["code"] == expected_code, name


def test_compliance_summary_counts_categories_and_severities():
    findings = [
        {"name": "SQL Injection", "severity": "Critical", "cwe": "CWE-89"},
        {"name": "Reflected XSS", "severity": "High", "cwe": "CWE-79"},
        {"name": "Reflected XSS (second param)", "severity": "Medium", "cwe": "CWE-79"},
        {"name": "Mystery informational finding", "severity": "Info"},
    ]

    summary = build_compliance_summary(findings)

    owasp = summary["owasp_2021"]
    assert owasp["mapped_count"] == 3
    assert owasp["unmapped_count"] == 1
    assert owasp["categories"]["A03"]["finding_count"] == 3
    assert owasp["categories"]["A03"]["severities"]["Critical"] == 1
    assert owasp["categories"]["A03"]["severities"]["High"] == 1
    assert owasp["categories"]["A03"]["severities"]["Medium"] == 1
    assert summary["wstg"]["chapters"]["WSTG-INPV"] == 3


def test_compliance_summary_is_empty_but_valid_without_findings():
    summary = build_compliance_summary([])

    assert summary["owasp_2021"]["mapped_count"] == 0
    assert summary["owasp_2021"]["unmapped_count"] == 0
    assert summary["wstg"]["chapters"] == {}


def test_every_catalog_entry_is_complete_and_consistent():
    assert sorted(OWASP_2021_CATEGORIES) == [
        "A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"
    ]
    for code, category in OWASP_2021_CATEGORIES.items():
        assert category["id"].startswith(code + ":")
        assert category["title_en"]
        assert category["title_ar"]

    for chapter_id, chapter in WSTG_CHAPTERS.items():
        assert chapter_id.startswith("WSTG-")
        assert chapter["title_en"]
        assert chapter["title_ar"]


def test_every_family_pattern_points_to_known_catalog_entries():
    from scanner.compliance import _CWE_TO_STANDARDS, _FAMILY_PATTERNS

    for cwe, mapping in _CWE_TO_STANDARDS.items():
        assert mapping["owasp"] in OWASP_2021_CATEGORIES, cwe
        for chapter in mapping["wstg"]:
            assert chapter in WSTG_CHAPTERS, cwe

    for entry in _FAMILY_PATTERNS:
        assert entry["owasp"] in OWASP_2021_CATEGORIES
        for chapter in entry["wstg"]:
            assert chapter in WSTG_CHAPTERS
        assert entry["pattern"], "family pattern must not be empty"