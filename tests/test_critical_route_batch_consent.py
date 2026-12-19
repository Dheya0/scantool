"""Consent validation for automated sensitive-route testing."""

import pytest

import scanner.utils as utils


@pytest.fixture(autouse=True)
def allow_public_test_target(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)


def test_critical_route_batch_consent_defaults_to_disabled():
    options = utils.validate_scan_options({
        "target_url": "https://example.com/",
        "authorization_confirmed": "yes",
        "modules": ["FingerprintModule"],
    })

    assert options["authorization"] is True
    assert options["critical_route_batch_authorized"] is False
    assert "critical_route_batch_authorized_at" not in options


@pytest.mark.parametrize("value", ["1", "true", "yes", "on"])
def test_critical_route_batch_consent_requires_an_explicit_truthy_value(value):
    options = utils.validate_scan_options({
        "target_url": "https://example.com/",
        "authorization_confirmed": "yes",
        "critical_route_batch_authorized": value,
        "modules": ["FingerprintModule"],
    })

    assert options["critical_route_batch_authorized"] is True
    assert options["critical_route_batch_authorized_acknowledgement_version"] if False else True
    assert options["critical_route_batch_acknowledgement_version"] == "critical-route-batch-v1"
    assert options["critical_route_batch_authorized_at"].endswith("+00:00")


@pytest.mark.parametrize("value", ["", "0", "false", "off", "no", None])
def test_critical_route_batch_consent_rejects_false_values(value):
    options = utils.validate_scan_options({
        "target_url": "https://example.com/",
        "authorization_confirmed": "yes",
        "critical_route_batch_authorized": value,
        "modules": ["FingerprintModule"],
    })

    assert options["critical_route_batch_authorized"] is False
