"""
tests/test_segment_hiding.py
==============================
Unit tests for f2af.techniques.segment_hiding.SegmentHiding.

The mock image is built with segment_count_ckpt/sit/nat/ssa = 2 each
and main_blkaddr = 9. SIT blocks start at blkaddr 3.

SegmentHiding scans SIT entries for segments with validity < 10%.
In our mock image all SIT entries are random bytes, so vblocks (lower
10 bits of the first uint16) will vary. We patch the SIT blocks to
produce predictable candidate segments before testing.
"""

import struct

from f2af.parser.structures import F2FS_BLKSIZE
from f2af.techniques.segment_hiding import BLOCKS_PER_SEGMENT, SegmentHiding

SIT_ENTRY_SIZE = 74
SIT_ENTRIES_PER_BLOCK = F2FS_BLKSIZE // SIT_ENTRY_SIZE  # 55


def _zero_sit_block(image, blk_idx: int):
    """
    Write a SIT block where all entries have vblocks=0 (all blocks invalid).
    This makes every segment a candidate for SegmentHiding.
    """
    raw = bytearray(F2FS_BLKSIZE)
    # vblocks field is the first uint16 of each SIT entry; 0 = no valid blocks
    for e in range(SIT_ENTRIES_PER_BLOCK):
        struct.pack_into("<H", raw, e * SIT_ENTRY_SIZE, 0)
    image.write_block(image.sit_blkaddr + blk_idx, bytes(raw))


class TestSegmentHiding:
    def test_capacity_positive_after_zeroed_sit(self, writable_image):
        _zero_sit_block(writable_image, 0)
        t = SegmentHiding(writable_image, seed=0)
        assert t.capacity() > 0

    def test_write_read_roundtrip(self, writable_image):
        _zero_sit_block(writable_image, 0)
        t = SegmentHiding(writable_image, seed=0)
        payload = b"segment_hiding_test_payload_2025"
        t.write(payload)
        assert t.read() == payload

    def test_clear_removes_payload(self, writable_image):
        _zero_sit_block(writable_image, 0)
        t = SegmentHiding(writable_image, seed=0)
        t.write(b"hidden in segment")
        t.clear()
        assert t.read() == b""

    def test_no_candidates_when_sit_full(self, writable_image):
        """A fully-valid SIT (vblocks = BLOCKS_PER_SEGMENT) has no candidates."""
        raw = bytearray(F2FS_BLKSIZE)
        for e in range(SIT_ENTRIES_PER_BLOCK):
            struct.pack_into("<H", raw, e * SIT_ENTRY_SIZE, BLOCKS_PER_SEGMENT)
        writable_image.write_block(writable_image.sit_blkaddr, bytes(raw))
        t = SegmentHiding(writable_image, seed=0)
        assert t.capacity() == 0

    def test_encrypted_roundtrip(self, writable_image):
        from f2af.crypto.engine import decrypt, encrypt

        _zero_sit_block(writable_image, 0)
        t = SegmentHiding(writable_image, seed=0)
        plaintext = b"encrypted segment payload"
        blob = encrypt(plaintext, "segment_pw_2025")
        t.write(blob)
        assert decrypt(t.read(), "segment_pw_2025") == plaintext

    def test_repr(self, writable_image):
        t = SegmentHiding(writable_image, seed=0)
        assert "SegmentHiding" in repr(t)
        assert "Segment" in repr(t)
