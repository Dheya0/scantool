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
    ) == 0.55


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
    assert matching[0]["corroboration_count"] == 1


def test_confidence_is_capped_when_only_a_location_is_supplied(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Critical SQL Injection",
        severity="Critical",
        description="test",
        cwe="CWE-89",
        remediation="test",
        evidence={
            "url": "https://target.example.test/search",
            "parameter": "q",
        },
        confidence=0.99,
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["confidence_before_evidence_cap"] == 0.99
    assert finding["confidence"] == 0.60
    assert finding["confidence_source"] == "module_numeric"
    assert finding["evidence_assessment"]["level"] == "location_only"
    assert finding["evidence_review_required"] is True


def test_response_backed_finding_has_a_higher_evidence_ceiling(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Reflected Input Injection",
        severity="High",
        description="test",
        cwe="CWE-79",
        remediation="test",
        evidence={
            "url": "https://target.example.test/search",
            "parameter": "q",
            "payload_sent": "<probe-unique>",
            "status_code": 200,
            "response_marker": "<probe-unique>",
            "reflected": True,
        },
        confidence=0.99,
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["evidence_assessment"]["level"] == "response_verified"
    assert finding["confidence"] == 0.90
    assert finding["evidence_review_required"] is False


def test_static_source_to_sink_evidence_is_classified_separately(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="Potential DOM XSS",
        severity="Medium",
        description="test",
        cwe="CWE-79",
        remediation="test",
        evidence={
            "source_url": "https://target.example.test/app.js",
            "source": "location.hash",
            "sink": "innerHTML",
            "snippet": "element.innerHTML = location.hash",
            "line": 42,
        },
        confidence=0.99,
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["evidence_assessment"]["level"] == "static_data_flow"
    assert finding["confidence"] == 0.80


def test_two_origin_cors_matrix_is_structured_evidence(monkeypatch):
    engine = _engine(monkeypatch)
    engine.add_vulnerability(
        name="CORS Misconfiguration",
        severity="Medium",
        description="test",
        cwe="CWE-942",
        remediation="test",
        evidence={
            "url": "https://target.example.test/api",
            "probes": [
                {
                    "origin": "https://one.invalid",
                    "allow_origin": "https://one.invalid",
                    "allow_credentials": "true",
                },
                {
                    "origin": "https://two.invalid",
                    "allow_origin": "https://two.invalid",
                    "allow_credentials": "true",
                },
            ],
        },
        confidence=0.99,
    )

    finding = engine.results["vulnerabilities"][0]
    assert finding["evidence_assessment"]["level"] == "cross_origin_matrix"
    assert finding["confidence"] == 0.92


def test_duplicate_finding_merges_distinct_evidence_without_double_counting_risk(monkeypatch):
    engine = _engine(monkeypatch)
    identity = {
        "name": "SQL Injection",
        "severity": "Critical",
        "description": "test",
        "cwe": "CWE-89",
        "remediation": "test",
    }
    engine.add_vulnerability(
        **identity,
        evidence={
            "url": "https://target.example.test/search",
            "parameter": "q",
        },
        confidence=0.99,
    )
    engine.add_vulnerability(
        **identity,
        evidence={
            "url": "https://target.example.test/search",
            "parameter": "q",
            "payload_sent": "' OR '1'='1",
            "status_code": 500,
            "response_marker": "SQL syntax error",
        },
        confidence=0.95,
    )

    findings = engine.results["vulnerabilities"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["evidence_assessment"]["level"] == "response_verified"
    assert finding["confidence"] == 0.90
    assert finding["corroboration_count"] == 2
    assert len(finding["evidence"]["corroborating_observations"]) == 1
    assert engine.results["risk_score"] == 15


def test_same_title_location_and_parameter_with_different_cwe_are_distinct(monkeypatch):
    engine = _engine(monkeypatch)
    base = {
        "name": "Injection Finding",
        "severity": "High",
        "description": "test",
        "remediation": "test",
        "evidence": {
            "url": "https://target.example.test/endpoint",
            "parameter": "value",
        },
    }
    engine.add_vulnerability(**base, cwe="CWE-89")
    engine.add_vulnerability(**base, cwe="CWE-943")

    assert len(engine.results["vulnerabilities"]) == 2
    assert engine.results["risk_score"] == 20


def test_name_words_do_not_raise_default_confidence():
    assert EthicalSecurityScannerV7._estimate_confidence(
        "Blind SQL Injection Confirmed"
    ) == 0.55


def test_duplicate_finding_tracks_all_independent_source_modules(monkeypatch):
    from scanner.scan_context import ScanContext

    engine = _engine(monkeypatch)
    context_a = ScanContext(engine, module_name="SQLInjectionModuleV5")
    context_b = ScanContext(engine, module_name="GraphQLSecurityModule")
    evidence = {
        "url": "https://target.example.test/api/items",
        "header_name": "content-type",
        "header_value": "application/json",
        "response_status": 200,
    }

    context_a.add_vulnerability(
        name="Observed input handling",
        severity="Info",
        description="Read-only integration observation.",
        cwe="CWE-20",
        remediation="Review the input contract.",
        evidence=evidence,
        confidence=0.3,
    )
    context_b.add_vulnerability(
        name="Observed input handling",
        severity="Info",
        description="Independent engine observation.",
        cwe="CWE-20",
        remediation="Review the input contract.",
        evidence={**evidence, "response_status": 201},
        confidence=0.3,
    )

    assert len(engine.results["vulnerabilities"]) == 1
    finding = engine.results["vulnerabilities"][0]
    assert finding["source_module"] == "SQLInjectionModuleV5"
    assert finding["source_modules"] == [
        "GraphQLSecurityModule",
        "SQLInjectionModuleV5",
    ]
    assert finding["corroboration_count"] == 2



def test_cross_engine_titles_merge_on_same_cwe_and_request(monkeypatch):
    from scanner.scan_context import ScanContext

    engine = _engine(monkeypatch)
    common = {
        "url": "https://target.example.test/search?q=private-value",
        "method": "GET",
        "parameter": "q",
        "input_location": "query",
    }
    ScanContext(engine, module_name="SQLInjectionModule").add_vulnerability(
        name="Potential SQL Injection",
        severity="High",
        description="First engine observation.",
        cwe="CWE-089",
        remediation="Use parameterized queries.",
        evidence=common,
        confidence=0.99,
    )
    ScanContext(engine, module_name="DatabaseErrorModule").add_vulnerability(
        name="SQLi detected",
        severity="Critical",
        description="Independent response-backed observation.",
        cwe="89",
        remediation="Use parameterized queries.",
        evidence={
            **common,
            "payload_sent": "probe-value",
            "response_marker": "database error marker",
        },
        confidence=0.99,
    )

    assert len(engine.results["vulnerabilities"]) == 1
    finding = engine.results["vulnerabilities"][0]
    assert finding["name"] == "Potential SQL Injection"
    assert finding["aliases"] == ["SQLi detected"]
    assert finding["source_modules"] == [
        "DatabaseErrorModule", "SQLInjectionModule"
    ]
    assert finding["severity"] == "Critical"
    assert finding["finding_id"].startswith("FND-")
    assert finding["request_reference"].startswith("REQ-")
    assert finding["asset_locator"] == "https://target.example.test/search"
    assert finding["confidence"] == 0.90
    assert engine.results["risk_score"] == 15


def test_same_weakness_on_different_http_methods_is_not_merged(monkeypatch):
    engine = _engine(monkeypatch)
    for method in ("GET", "POST"):
        engine.add_vulnerability(
            name="SQL Injection",
            severity="High",
            description="test",
            cwe="CWE-89",
            remediation="test",
            evidence={
                "url": "https://target.example.test/items",
                "method": method,
                "parameter": "id",
                "input_location": "query",
            },
        )

    assert len(engine.results["vulnerabilities"]) == 2
    assert {
        item["request_method"] for item in engine.results["vulnerabilities"]
    } == {"GET", "POST"}



def test_passive_observations_are_separated_from_detection_engine_findings(monkeypatch):
    from scanner.scan_context import ScanContext

    engine = _engine(monkeypatch)
    ScanContext(
        engine, module_name="SharedObserver", origin_stage="discovery"
    ).add_vulnerability(
        name="Sensitive configuration observed",
        severity="Low",
        description="Passive observation.",
        cwe="CWE-16",
        remediation="Review configuration.",
        evidence={"url": "https://target.example.test/"},
    )
    finding = engine.results["vulnerabilities"][0]
    assert finding["detection_origin"] == "passive_discovery_observation"
    assert finding["origin_stage"] == "discovery"

    ScanContext(
        engine, module_name="SharedObserver", origin_stage="detection"
    ).add_vulnerability(
        name="Sensitive configuration observed",
        severity="Low",
        description="Active detector corroboration.",
        cwe="CWE-16",
        remediation="Review configuration.",
        evidence={"url": "https://target.example.test/", "header_name": "x-test"},
    )
    finding = engine.results["vulnerabilities"][0]
    assert finding["detection_origin"] == "mixed_observation_and_detection"
    assert finding["origin_stage"] == "discovery_and_detection"
    assert {item["origin"] for item in finding["observation_origins"]} == {
        "passive_discovery_observation", "detection_engine"
    }

    class PassiveDiscoveryModule:
        pass

    engine.passive_instances = [PassiveDiscoveryModule()]
    engine.add_vulnerability(
        name="Sensitive configuration observed",
        severity="Low",
        description="Passive observation.",
        cwe="CWE-16",
        remediation="Review configuration.",
        evidence={"url": "https://target.example.test/"},
        source_module="PassiveDiscoveryModule",
        source_stage="discovery",
    )
    finding = engine.results["vulnerabilities"][0]
    assert finding["detection_origin"] == "passive_discovery_observation"
    assert finding["origin_stage"] == "discovery"

    engine.add_vulnerability(
        name="Sensitive configuration observed",
        severity="Low",
        description="Detector corroboration.",
        cwe="CWE-16",
        remediation="Review configuration.",
        evidence={"url": "https://target.example.test/", "header_name": "x-test"},
        source_module="ConfigurationDetector",
        source_stage="detection",
    )
    finding = engine.results["vulnerabilities"][0]
    assert finding["detection_origin"] == "mixed_observation_and_detection"
    assert finding["origin_stage"] == "discovery_and_detection"
    assert {item["origin"] for item in finding["observation_origins"]} == {
        "passive_discovery_observation", "detection_engine"
    }
