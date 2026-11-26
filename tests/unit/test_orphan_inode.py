"""
tests/test_orphan_inode_misuse.py
"""

import struct

from f2af.techniques.orphan_inode_misuse import ORPHAN_FOOTER_OFFSET, OrphanInodeMisuse


class TestOrphanInodeMisuse:
    def _set_orphan_count(self, image, count: int):
        """Helper: write a specific active orphan count into the orphan block footer."""
        blkaddr = image.cp_blkaddr + 1
        raw = bytearray(image.read_block(blkaddr))
        struct.pack_into("<I", raw, ORPHAN_FOOTER_OFFSET, count)
        image.write_block(blkaddr, bytes(raw))

    def test_write_read_roundtrip_zero_orphans(self, writable_image):
        self._set_orphan_count(writable_image, 0)
        t = OrphanInodeMisuse(writable_image, seed=0)
        payload = b"orphan_misuse_payload"
        t.write(payload)
        assert t.read() == payload

    def test_capacity_respects_active_count(self, writable_image):
        self._set_orphan_count(writable_image, 100)
        t = OrphanInodeMisuse(writable_image, seed=0)
        # 100 active entries used → 920 × 4 = 3680 bytes available
        assert t.capacity() == (1020 - 100) * 4

    def test_clear(self, writable_image):
        self._set_orphan_count(writable_image, 0)
        t = OrphanInodeMisuse(writable_image, seed=0)
        t.write(b"hidden")
        t.clear()
        assert t.read() == b""
