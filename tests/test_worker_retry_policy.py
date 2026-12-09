"""Bounded retry policy tests for transient pre-scan infrastructure failures."""

import redis

from sqlalchemy.exc import OperationalError

from scanner.tasks import _is_transient_bootstrap_error, _setup_retry_policy


def test_setup_retry_policy_is_bounded_and_expands_backoff_intervals(monkeypatch):
    monkeypatch.setenv("SCAN_SETUP_RETRY_MAX", "99")
    monkeypatch.setenv("SCAN_SETUP_RETRY_INTERVALS_SECONDS", "5,20")

    policy = _setup_retry_policy()

    assert policy is not None
    assert policy.max == 5
    assert policy.intervals == [5, 20, 20, 20, 20]


def test_setup_retry_policy_can_be_disabled_by_operator(monkeypatch):
    monkeypatch.setenv("SCAN_SETUP_RETRY_MAX", "0")

    assert _setup_retry_policy() is None


def test_only_dependency_connectivity_errors_are_eligible_for_setup_retry():
    assert _is_transient_bootstrap_error(redis.exceptions.ConnectionError("redis down"))
    assert _is_transient_bootstrap_error(redis.exceptions.TimeoutError("redis timeout"))
    assert _is_transient_bootstrap_error(
        OperationalError("database unavailable", {}, RuntimeError("connection refused"))
    )
    assert not _is_transient_bootstrap_error(RuntimeError("invalid scan configuration"))
    assert not _is_transient_bootstrap_error(ValueError("invalid encrypted payload"))


def test_invalid_retry_environment_values_fall_back_to_safe_defaults(monkeypatch):
    monkeypatch.setenv("SCAN_SETUP_RETRY_MAX", "not-an-int")
    monkeypatch.setenv("SCAN_SETUP_RETRY_INTERVALS_SECONDS", "bad,also-bad")

    policy = _setup_retry_policy()

    assert policy is not None
    assert policy.max == 2
    assert policy.intervals == [15, 60]
