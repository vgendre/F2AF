"""
tests/test_node_page_slack.py
==============================
Unit tests for NodePageSlack.

The mock inode page is constructed with exactly `null_count` NULL_ADDR
(0x00000000) slots followed by non-zero sentinel values, so that
capacity() == null_count * 4 exactly.
"""

import struct

import pytest

from f2af.parser.structures import F2FS_BLKSIZE
from f2af.techniques.node_page_slack import I_ADDR_COUNT, I_ADDR_OFFSET, NULL_ADDR, NodePageSlack

SENTINEL = 0x12345678  # non-zero sentinel to mark "used" i_addr slots


def _make_node_page(image, null_count: int):
    """
    Write a mock inode node page to main_blkaddr:
      - First null_count i_addr entries = NULL_ADDR (0x00000000)
      - Remaining entries = SENTINEL (non-zero, so capacity = null_count*4)
    """
    raw = bytearray(F2FS_BLKSIZE)
    for i in range(I_ADDR_COUNT):
        off = I_ADDR_OFFSET + i * 4
        val = NULL_ADDR if i < null_count else SENTINEL
        struct.pack_into("<I", raw, off, val)
    image.write_block(image.main_blkaddr, bytes(raw))


class TestNodePageSlack:
    def test_capacity_equals_null_slots_times_four(self, writable_image):
        null_count = 200
        _make_node_page(writable_image, null_count)
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        assert t.capacity() == null_count * 4

    def test_write_read_roundtrip(self, writable_image):
        _make_node_page(writable_image, 500)
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        payload = b"node_page_slack_test_payload"
        t.write(payload)
        assert t.read() == payload

    def test_payload_too_large_raises(self, writable_image):
        _make_node_page(writable_image, 2)  # 8 bytes available, 4 consumed by length prefix
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        with pytest.raises(ValueError, match="exceeds available null slots"):
            t.write(b"x" * 100)

    def test_clear(self, writable_image):
        _make_node_page(writable_image, 100)
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        t.write(b"data")
        t.clear()
        assert t.read() == b""

    def test_no_null_slots_capacity_zero(self, writable_image):
        _make_node_page(writable_image, 0)
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        assert t.capacity() == 0

    def test_encrypted_roundtrip(self, writable_image):
        from f2af.crypto.engine import decrypt, encrypt

        _make_node_page(writable_image, 923)  # all slots null
        t = NodePageSlack(writable_image, seed=0, target_blkaddr=writable_image.main_blkaddr)
        plaintext = b"encrypted node page payload"
        blob = encrypt(plaintext, "research_pw_2025")
        t.write(blob)
        recovered = t.read()
        assert decrypt(recovered, "research_pw_2025") == plaintext
