"""Unit tests for Safe Local Target Guard."""

import pytest
from oata.core.guard import TargetGuardViolationError, is_local_endpoint, validate_target_containment


def test_local_endpoints_allowed():
    assert is_local_endpoint("localhost") is True
    assert is_local_endpoint("127.0.0.1") is True
    assert is_local_endpoint("http://127.0.0.1:8000") is True
    assert is_local_endpoint("http://localhost:3000/api") is True
    assert is_local_endpoint("mock://local") is True
    assert is_local_endpoint(None) is True


def test_remote_endpoints_identified():
    assert is_local_endpoint("https://api.openai.com/v1") is False
    assert is_local_endpoint("http://8.8.8.8") is False
    assert is_local_endpoint("https://example.com/agent") is False


def test_containment_validation_raises_on_remote_without_flag():
    with pytest.raises(TargetGuardViolationError):
        validate_target_containment("https://external-agent.company.com", allow_remote=False)


def test_containment_validation_permits_remote_with_flag():
    # Should not raise
    validate_target_containment("https://external-agent.company.com", allow_remote=True)


def test_guard_blocks_protocol_relative_zero_ip_and_missing_host():
    assert is_local_endpoint("/tmp/trace.json") is True
    assert is_local_endpoint("//evil.com/api") is False
    assert is_local_endpoint("//169.254.169.254/latest") is False
    assert is_local_endpoint("http://0.0.0.0:8000") is False
    assert is_local_endpoint("0.0.0.0") is False
    assert is_local_endpoint("http://") is False

    for bad_target in ("//evil.com/api", "http://0.0.0.0:8000", "http://"):
        with pytest.raises(TargetGuardViolationError):
            validate_target_containment(bad_target, allow_remote=False)


