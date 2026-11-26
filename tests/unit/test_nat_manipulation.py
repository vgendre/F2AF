"""
tests/test_nat_manipulation.py
================================
Unit tests for f2af.techniques.nat_manipulation.NATManipulation.
"""

from f2af.techniques.nat_manipulation import NATManipulation


class TestNATManipulation:
    def test_capacity_positive(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        assert t.capacity() > 0

    def test_write_read_roundtrip(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        payload = b"NAT_test_payload_0123456789ABCDEF"
        t.write(payload)
        recovered = t.read()
        assert recovered == payload

    def test_write_read_encrypted_payload(self, writable_image):
        from f2af.crypto.engine import decrypt, encrypt

        t = NATManipulation(writable_image, seed=0)
        plaintext = b"confidential research data"
        blob = encrypt(plaintext, "research_pw")
        t.write(blob)
        recovered_blob = t.read()
        assert decrypt(recovered_blob, "research_pw") == plaintext

    def test_clear_zeroes_region(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        t.write(b"data to be cleared")
        t.clear()
        # After clear, read() should return empty (length field is zero)
        recovered = t.read()
        assert recovered == b""

    def test_capacity_does_not_exceed_image(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        assert t.capacity() <= writable_image.sb.block_count * 4096

    def test_repr(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        r = repr(t)
        assert "NATManipulation" in r
        assert "NAT" in r
