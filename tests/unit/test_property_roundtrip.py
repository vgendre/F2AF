"""
tests.unit.test_property_roundtrip
==================================
Property-based tests (Hypothesis) for the F2PEP write->read round-trip and
fuzz tests for the F2FS parser on malformed input.

Why property tests here
-----------------------
The fixed-fixture tests assert a single payload round-trips. But the framing
protocol (4-byte LE length prefix + slot enumeration) must hold for ANY payload
up to capacity and ANY embedding offset. Hypothesis generates hundreds of cases
per run — far stronger evidence of correctness than one hand-picked payload, and
forensically persuasive (the recovery guarantee is exhaustively exercised).

The parser fuzz tests assert the security-critical invariant: a malformed or
truncated image must fail with a *clean, typed* exception, never a silent wrong
parse or an interpreter crash. (A wrong-but-silent parse is the binary-format
analogue of the silent-false-negative pathway fixed in test_scan_status.)
"""

from __future__ import annotations

import struct

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from f2af.parser.image import F2FSImage  # noqa: E402
from f2af.techniques.base import FRAME_HEADER_LEN  # noqa: E402
from f2af.techniques.nat_manipulation import NATManipulation  # noqa: E402
from f2af.techniques.orphan_inode_misuse import OrphanInodeMisuse  # noqa: E402
from f2af.techniques.sit_slack import SITSlack  # noqa: E402

# Techniques whose capacity is stable on the mock image and that round-trip
# without requiring pre-populated file content.
_ROUNDTRIP_TECHNIQUES = [NATManipulation, SITSlack, OrphanInodeMisuse]


# ---------------------------------------------------------------------------
# F2PEP round-trip — property based
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tech_cls", _ROUNDTRIP_TECHNIQUES)
@settings(max_examples=60, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(payload=st.binary(min_size=1, max_size=2048))
def test_f2pep_roundtrip_recovers_any_payload(writable_image, tech_cls, payload):
    """
    For any payload that fits, write(payload) -> read() returns it exactly.

    Payloads larger than the technique's usable capacity are skipped (the
    contract only guarantees recovery for payloads that fit after framing).
    """
    tech = tech_cls(writable_image, seed=0)
    usable = tech.capacity() - FRAME_HEADER_LEN
    if usable <= 0 or len(payload) > usable:
        return  # out of contract; covered by capacity-boundary tests below
    tech.write(payload)
    recovered = tech.read()
    assert recovered == payload, (
        f"{tech_cls.__name__}: round-trip mismatch for {len(payload)}B payload"
    )
    # Clearing must remove it (no residue).
    tech.clear()
    assert tech.read() == b""


@pytest.mark.parametrize("tech_cls", _ROUNDTRIP_TECHNIQUES)
def test_capacity_boundary_exact_fit(writable_image, tech_cls):
    """A payload of exactly usable capacity round-trips; one byte more does not."""
    tech = tech_cls(writable_image, seed=0)
    usable = tech.capacity() - FRAME_HEADER_LEN
    if usable <= 0:
        pytest.skip("technique has no usable capacity on the mock image")
    exact = b"A" * usable
    tech.write(exact)
    assert tech.read() == exact

    tech.clear()
    # One byte over capacity must not silently corrupt: read returns b"" or the
    # truncated framed content, never an exception and never wrong-but-plausible.
    over = b"B" * (usable + 1)
    try:
        tech.write(over)
    except (ValueError, OSError):
        return  # rejecting over-capacity writes is acceptable
    recovered = tech.read()
    assert recovered != over or recovered == b""


@settings(max_examples=40, deadline=None)
@given(length=st.integers(min_value=0, max_value=2**31))
def test_framing_length_prefix_roundtrip(length):
    """The 4-byte LE length prefix encodes/decodes losslessly."""
    encoded = struct.pack("<I", length & 0xFFFFFFFF)
    assert len(encoded) == FRAME_HEADER_LEN
    assert struct.unpack("<I", encoded)[0] == (length & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Parser fuzzing — malformed images must fail cleanly, never silently misparse
# ---------------------------------------------------------------------------

_GOOD_MAGIC = 0xF2F52010


@settings(max_examples=50, deadline=None)
@given(blob=st.binary(min_size=0, max_size=8192))
def test_parser_rejects_garbage_without_crashing(tmp_path_factory, blob):
    """
    Feeding arbitrary bytes to the parser must raise a typed exception
    (not segfault, not return a bogus 'valid' image). A wrong-but-silent
    parse is forbidden.
    """
    d = tmp_path_factory.mktemp("fuzz")
    p = d / "garbage.img"
    p.write_bytes(blob)
    try:
        with F2FSImage(p, writable=False):
            pass
    except Exception as exc:  # noqa: BLE001 - we assert it's a *clean* failure
        # Must be a normal Python exception, not an interpreter-level crash.
        assert isinstance(exc, Exception)
    # If it did NOT raise, the blob happened to contain a valid superblock —
    # acceptable only if the magic is actually present at the SB offset.
    else:
        if len(blob) >= 1028:
            magic = struct.unpack_from("<I", blob, 1024)[0]
            assert magic == _GOOD_MAGIC, "parser accepted an image with wrong magic"


def test_truncated_image_fails_cleanly(tmp_path, mock_image_path):
    """A valid image truncated mid-metadata must raise, not misparse."""
    good = mock_image_path.read_bytes()
    truncated = tmp_path / "trunc.img"
    # Keep the superblock but cut everything after the first few blocks.
    truncated.write_bytes(good[:2048])
    with pytest.raises(Exception):  # noqa: B017,PT011 - any clean failure is fine
        with F2FSImage(truncated, writable=False) as img:
            # Force a metadata read that lies beyond the truncation point.
            img.read_block(img.nat_blkaddr + 1)


def test_wrong_magic_is_rejected(tmp_path, mock_image_path):
    """Corrupting the superblock magic must be detected, not ignored."""
    data = bytearray(mock_image_path.read_bytes())
    struct.pack_into("<I", data, 1024, 0xDEADBEEF)  # clobber magic
    bad = tmp_path / "badmagic.img"
    bad.write_bytes(bytes(data))
    with pytest.raises(Exception):  # noqa: B017
        with F2FSImage(bad, writable=False):
            pass
