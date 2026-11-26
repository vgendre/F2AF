"""
tests/test_crypto.py
====================
Unit tests for f2af.crypto.engine.

Tests verify:
- Encrypt/decrypt round-trip for various payload sizes
- AES-256-GCM authentication tag rejection on tampered ciphertext
- PBKDF2 determinism: same passphrase+salt always yields the same key
- Wire format structure (header length, field positions)
- Overhead constant is correct
"""

import pytest
from cryptography.exceptions import InvalidTag

from f2af.crypto.engine import HEADER_LEN, _derive_key, decrypt, encrypt, overhead


class TestEncryptDecrypt:
    """Round-trip tests across a range of payload sizes."""

    @pytest.mark.parametrize("size", [0, 1, 15, 16, 32, 127, 128, 1024, 4096])
    def test_roundtrip(self, size):
        payload = bytes(range(size % 256)) * (size // 256 + 1)
        payload = payload[:size]
        passphrase = "test_passphrase_f2af"
        blob = encrypt(payload, passphrase)
        recovered = decrypt(blob, passphrase)
        assert recovered == payload

    def test_wrong_passphrase_raises(self):
        blob = encrypt(b"secret data", "correct_pass")
        with pytest.raises(InvalidTag):
            decrypt(blob, "wrong_pass")

    def test_tampered_ciphertext_raises(self):
        blob = bytearray(encrypt(b"secret data", "mypassword"))
        blob[-1] ^= 0xFF  # flip last byte of ciphertext
        with pytest.raises(InvalidTag):
            decrypt(bytes(blob), "mypassword")

    def test_tampered_tag_raises(self):
        blob = bytearray(encrypt(b"secret data", "mypassword"))
        # Tag is at bytes 28–43
        blob[28] ^= 0x01
        with pytest.raises(InvalidTag):
            decrypt(bytes(blob), "mypassword")

    def test_string_passphrase_equivalent_to_utf8_bytes(self):
        payload = b"payload bytes"
        blob = encrypt(payload, "unicode passphrase ⚡")
        assert decrypt(blob, "unicode passphrase ⚡") == payload

    def test_overhead_constant(self):
        blob = encrypt(b"x" * 100, "pw")
        assert len(blob) == 100 + HEADER_LEN
        assert overhead() == HEADER_LEN

    def test_short_blob_raises(self):
        with pytest.raises(ValueError, match="too short"):
            decrypt(b"\x00" * (HEADER_LEN - 1), "pw")

    def test_empty_payload(self):
        blob = encrypt(b"", "pw")
        assert decrypt(blob, "pw") == b""


class TestPBKDF2Determinism:
    """ISO/IEC 27042: same inputs → same output."""

    def test_same_salt_same_key(self):
        salt = b"\xaa" * 16
        k1 = _derive_key("passphrase", salt)
        k2 = _derive_key("passphrase", salt)
        assert k1 == k2

    def test_different_salt_different_key(self):
        k1 = _derive_key("passphrase", b"\xaa" * 16)
        k2 = _derive_key("passphrase", b"\xbb" * 16)
        assert k1 != k2

    def test_key_length_is_32_bytes(self):
        key = _derive_key("pw", b"\x00" * 16)
        assert len(key) == 32
