"""Regression tests for severity normalization and overall report risk classification."""

from scanner.utils import _prepare_report_context


def test_many_low_findings_do_not_accidentally_become_critical():
    results = {
        "risk_score": 41,
        "vulnerabilities": [{"name": f"Header {i}", "severity": "Low"} for i in range(41)],
    }

    context = _prepare_report_context(results, "en")

    assert context["risk_level"]["text_en"] == "Low"
    assert context["chart_data"]["low"] == 41
    assert context["chart_data"]["critical"] == 0
    assert context["chart_percentages"]["low"] == 100.0


def test_overall_risk_uses_the_highest_normalized_finding_severity():
    results = {
        "risk_score": 500,
        "vulnerabilities": (
            [{"severity": "low"} for _ in range(50)]
            + [{"severity": "hIgH"}]
        ),
    }

    context = _prepare_report_context(results, "en")

    assert context["risk_level"]["text_en"] == "High"
    assert context["chart_data"]["high"] == 1
    assert context["chart_data"]["low"] == 50


def test_report_severity_counts_are_calculated_after_alias_normalization():
    results = {
        "risk_score": 0,
        "vulnerabilities": [
            {"severity": "Moderate"},
            {"severity": "informational"},
            {"severity": "critical"},
            None,
        ],
    }

    context = _prepare_report_context(results, "en")

    assert context["chart_data"] == {
        "critical": 1, "high": 0, "medium": 1, "low": 0, "info": 1
    }
    assert len(context["results"]["vulnerabilities"]) == 3
    assert context["risk_level"]["text_en"] == "Critical"
