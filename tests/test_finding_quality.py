"""Regression tests for normalized findings and trustworthy confidence scores."""

import logging
import threading

import pytest

import scanner.scanner_core as core
from scanner.scanner_core import EthicalSecurityScannerV7


def _engine(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = object.__new__(EthicalSecurityScannerV7)
    engine.scan_id = "finding-quality-test"
    engine.logger = logging.getLogger("finding-quality-tests")
    engine.vulnerability_lock = threading.RLock()
    engine.results = {"vulnerabilities": [], "risk_score": 0}
    return engine


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0.0, 0.0),
        (0.42, 0.42),
        (1.0, 1.0),
        ("0.73", 0.73),
        ("High", 0.85),
        ("hIgH", 0.85),
        ("Certain", 0.95),
        ("informational", 0.30),
    ],
)
def test_confidence_accepts_valid_probabilities_and_named_levels(value, expected):
    assert EthicalSecurityScannerV7._coerce_confidence(value, "generic finding") == expected


@pytest.mark.parametrize(
    "value",
    [
        -0.01,
        1.01,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        [],
        {},
        "not-a-confidence-level",
    ],
)
def test_invalid_confidence_falls_back_to_conservative_estimate(value):
    assert EthicalSecurityScannerV7._coerce_confidence(
        value, "Potential SQL injection"
    ) == 0.60


def test_unknown_severity_is_normalized_to_info_without_inflating_risk(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Unexpected module finding",
        severity="urgent",
        description="test",
        cwe="CWE-1",
        remediation="test",
        evidence={"url": "https://target.example.test/"},
        confidence=0.99,
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["severity"] == "Info"
    assert finding["cvss_score"] == 0.0
    assert finding["cvss_is_estimate"] is True
    assert finding["cvss_estimate_method"] == "severity_bucket_not_official_cvss"
    assert engine.results["risk_score"] == 0


def test_moderate_alias_maps_to_medium_and_canonical_risk_score(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Moderate test finding",
        severity="moderate",
        description="test",
        cwe="CWE-1",
        remediation="test",
        evidence={"url": "https://target.example.test/"},
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["severity"] == "Medium"
    assert finding["cvss_score"] == 5.4
    assert engine.results["risk_score"] == 5


def test_non_dictionary_evidence_is_preserved_without_crashing(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Finding with malformed evidence",
        severity="High",
        description="test",
        cwe=None,
        remediation="test",
        evidence="response marker found",
    )

    assert engine.results["vulnerabilities"][0]["evidence"] == {
        "raw_evidence": "response marker found"
    }


def test_duplicate_finding_is_not_added_twice_even_with_legacy_bad_entries(monkeypatch):
    engine = _engine(monkeypatch)
    engine.results["vulnerabilities"].append(
        {"name": "Legacy malformed entry", "evidence": None}
    )

    for _ in range(2):
        engine.add_vulnerability(
            name="SQL Injection",
            severity="Critical",
            description="test",
            cwe="CWE-89",
            remediation="test",
            evidence={
                "url": "https://target.example.test/search",
                "parameter": "q",
            },
        )

    matching = [
        item for item in engine.results["vulnerabilities"]
        if item.get("name") == "SQL Injection"
    ]
    assert len(matching) == 1
    assert engine.results["risk_score"] == 15
