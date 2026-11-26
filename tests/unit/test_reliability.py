"""Unit tests for read-only F2AF reliability checks."""

import pytest

from f2af.acquisition.reliability import run_reliability_check


def test_reliability_no_audit_passes_on_mock_image(mock_image_path):
    result = run_reliability_check(mock_image_path, repetitions=2, include_audit=False)

    assert result.reliable is True
    assert result.stable_hash is True
    assert result.stable_parse is True
    assert result.stable_capacity is True
    assert result.stable_audit is None
    assert len(result.observations) == 2


def test_reliability_rejects_single_repetition(mock_image_path):
    with pytest.raises(ValueError, match="at least 2"):
        run_reliability_check(mock_image_path, repetitions=1, include_audit=False)
