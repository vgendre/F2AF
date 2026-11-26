"""
tests/test_checkpoint_abuse.py
================================
"""

import pytest

from f2af.techniques.checkpoint_abuse import CP_RESERVED_SIZE, CheckpointAbuse


class TestCheckpointAbuse:
    def test_capacity(self, writable_image):
        t = CheckpointAbuse(writable_image, seed=0)
        # capacity() = CP_RESERVED_SIZE (total hiding space, frame header included),
        # consistent with all other technique capacity() definitions.
        # Maximum writable payload = capacity() - FRAME_HEADER_LEN = 4006 bytes.
        assert t.capacity() == CP_RESERVED_SIZE

    def test_write_read_roundtrip(self, writable_image):
        t = CheckpointAbuse(writable_image, seed=0)
        payload = b"checkpoint_abuse_test_payload"
        t.write(payload)
        assert t.read() == payload

    def test_payload_too_large_raises(self, writable_image):
        t = CheckpointAbuse(writable_image, seed=0)
        with pytest.raises(ValueError, match="exceeds capacity"):
            t.write(b"x" * (CP_RESERVED_SIZE + 1))

    def test_clear(self, writable_image):
        t = CheckpointAbuse(writable_image, seed=0)
        t.write(b"hidden data")
        t.clear()
        assert t.read() == b""

    def test_encrypted_roundtrip(self, writable_image):
        from f2af.crypto.engine import decrypt, encrypt

        t = CheckpointAbuse(writable_image, seed=0)
        plaintext = b"checkpoint stale pack encrypted payload"
        blob = encrypt(plaintext, "ckpt_pw")
        t.write(blob)
        assert decrypt(t.read(), "ckpt_pw") == plaintext
