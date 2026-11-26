"""
tests.unit.test_technique_registry
==================================
Tests for the technique plugin registry: T1-T6 only.
"""

from __future__ import annotations

import pytest

from f2af.techniques import (
    ALL_TECHNIQUES,
    CheckpointAbuse,
    NATManipulation,
    NodePageSlack,
    OrphanInodeMisuse,
    SegmentHiding,
    SITSlack,
)
from f2af.techniques import registry as reg

_EXPECTED_T1_T6 = [
    NATManipulation,
    CheckpointAbuse,
    SITSlack,
    OrphanInodeMisuse,
    NodePageSlack,
    SegmentHiding,
]


def test_all_techniques_is_exactly_t1_t6():
    """ALL_TECHNIQUES must contain exactly the 6 evaluated techniques."""
    assert ALL_TECHNIQUES == _EXPECTED_T1_T6
    assert len(ALL_TECHNIQUES) == 6


def test_registry_keys_match_cli_keys():
    registry = reg.get_registry()
    assert set(registry) >= {"nat", "checkpoint", "sit", "orphan", "nodesl", "segment"}
    assert registry["nat"] is NATManipulation
    assert registry["segment"] is SegmentHiding


def test_get_technique_lookup():
    assert reg.get_technique("nat") is NATManipulation
    with pytest.raises(KeyError) as ei:
        reg.get_technique("does_not_exist")
    assert "nat" in str(ei.value)


def test_duplicate_key_rejected():
    class _Dummy:
        pass
    with pytest.raises(ValueError):
        reg.register_class("nat", _Dummy)


def test_override_allows_replacement():
    class _Dummy:
        pass
    try:
        reg.register_class("nat", _Dummy, override=True)
        assert reg.get_technique("nat") is _Dummy
    finally:
        reg.register_class("nat", NATManipulation, override=True)


def test_decorator_registration():
    @reg.register_technique("unit_test_tech")
    class _PluginTech:
        pass
    try:
        assert reg.get_technique("unit_test_tech") is _PluginTech
        assert _PluginTech in reg.all_techniques()
    finally:
        reg._REGISTRY.pop("unit_test_tech", None)
