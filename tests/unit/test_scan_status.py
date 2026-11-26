"""
tests.unit.test_scan_status
===========================
Regression tests locking the forensic tri-state invariant:

    A scan that FAILS (parse error, missing region, exception) must report
    ScanStatus.INCONCLUSIVE and must NEVER be counted as a clean/negative
    verdict by any aggregator.

This is the guard for the silent-false-negative pathway identified in the
multi-expert review: previously a crashed scan returned is_anomalous=False
and was scored as "image is clean", which is a forensic false negative.
"""

from __future__ import annotations

import pytest

from f2af.analysis.detector import (
    BaseDetector,
    DetectionResult,
    ScanStatus,
    aggregate_verdict,
)

# ---------------------------------------------------------------------------
# DetectionResult tri-state
# ---------------------------------------------------------------------------


def test_error_result_is_inconclusive_not_clean():
    """_error_result must yield INCONCLUSIVE, never a clean negative."""

    class _D(BaseDetector):
        name = "TEST"

        def scan_all(self):
            return []

    res = _D()._error_result("NAT_slack", RuntimeError("block read failed"))
    assert res.status is ScanStatus.INCONCLUSIVE
    # is_anomalous stays False for back-compat, but status is the authority.
    assert res.is_anomalous is False
    assert res.status is not ScanStatus.CLEAN


def test_legacy_construction_derives_status():
    """Constructing the legacy way (no status) auto-derives a consistent status."""
    anom = DetectionResult("D", "r", True, 0.9, 1.0, None, "e", "l", "unencrypted")
    clean = DetectionResult("D", "r", False, 0.0, 0.0, None, "e", "l", "none")
    assert anom.status is ScanStatus.ANOMALOUS
    assert clean.status is ScanStatus.CLEAN


def test_to_dict_serialises_status_as_string():
    res = DetectionResult("D", "r", True, 0.9, 1.0, None, "e", "l", "unencrypted")
    d = res.to_dict()
    assert d["status"] == "anomalous"
    assert isinstance(d["status"], str)


def test_is_decisive():
    assert ScanStatus.ANOMALOUS.is_decisive()
    assert ScanStatus.CLEAN.is_decisive()
    assert not ScanStatus.INCONCLUSIVE.is_decisive()


# ---------------------------------------------------------------------------
# aggregate_verdict — the critical aggregation contract
# ---------------------------------------------------------------------------


def _mk(status: ScanStatus, region: str = "NAT_slack", conf: float = 0.0):
    return DetectionResult(
        "D",
        region,
        status is ScanStatus.ANOMALOUS,
        conf,
        0.0,
        None,
        "e",
        "l",
        "unencrypted",
        status=status,
    )


def test_all_inconclusive_aggregates_to_inconclusive():
    """THE KEY GUARD: every region failed -> INCONCLUSIVE, not CLEAN."""
    verdict, conf = aggregate_verdict([_mk(ScanStatus.INCONCLUSIVE), _mk(ScanStatus.INCONCLUSIVE)])
    assert verdict is ScanStatus.INCONCLUSIVE
    assert verdict is not ScanStatus.CLEAN


def test_empty_results_is_inconclusive():
    assert aggregate_verdict([])[0] is ScanStatus.INCONCLUSIVE


def test_one_clean_among_inconclusive_is_clean():
    verdict, _ = aggregate_verdict([_mk(ScanStatus.INCONCLUSIVE), _mk(ScanStatus.CLEAN)])
    assert verdict is ScanStatus.CLEAN


def test_any_anomalous_wins():
    verdict, conf = aggregate_verdict(
        [
            _mk(ScanStatus.INCONCLUSIVE),
            _mk(ScanStatus.CLEAN),
            _mk(ScanStatus.ANOMALOUS, conf=0.8),
        ]
    )
    assert verdict is ScanStatus.ANOMALOUS
    assert conf == pytest.approx(0.8)


def test_relevant_region_filter():
    """Filtering to a region with no decisive result -> INCONCLUSIVE."""
    results = [
        _mk(ScanStatus.ANOMALOUS, region="SIT_slack", conf=0.9),
        _mk(ScanStatus.INCONCLUSIVE, region="NAT_slack"),
    ]
    # Restrict to NAT_slack (only an inconclusive there) -> INCONCLUSIVE,
    # NOT clean, even though another region was anomalous.
    verdict, _ = aggregate_verdict(results, relevant_regions={"NAT_slack"})
    assert verdict is ScanStatus.INCONCLUSIVE


def test_confidence_is_max_over_anomalous():
    verdict, conf = aggregate_verdict(
        [
            _mk(ScanStatus.ANOMALOUS, conf=0.4),
            _mk(ScanStatus.ANOMALOUS, conf=0.7),
        ]
    )
    assert verdict is ScanStatus.ANOMALOUS
    assert conf == pytest.approx(0.7)
