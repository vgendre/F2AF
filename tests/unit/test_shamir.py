"""
Unit tests for Shamir secret sharing over GF(2^8) with Rijndael polynomial.
"""

import pytest

from f2af.crypto.engine import (
    GF256_IRREDUCIBLE,
    _gf256_inv,
    _gf256_mul,
    _gf256_pow,
    combine_shares,
    split_secret,
)


class TestGF256Arithmetic:
    def test_rijndael_polynomial_constant(self):
        assert GF256_IRREDUCIBLE == 0x11B

    def test_mul_identity(self):
        for a in [0, 1, 0x53, 0xFF]:
            assert _gf256_mul(a, 1) == a
            assert _gf256_mul(1, a) == a

    def test_mul_zero(self):
        assert _gf256_mul(0, 0xFF) == 0
        assert _gf256_mul(0xFF, 0) == 0

    def test_inverse_round_trip(self):
        for a in [1, 2, 3, 0x53, 0xCA, 0xFF]:
            inv = _gf256_inv(a)
            assert _gf256_mul(a, inv) == 1

    def test_inverse_of_zero_raises(self):
        with pytest.raises(ZeroDivisionError):
            _gf256_inv(0)

    def test_fermat_little_theorem(self):
        # In GF(2^8), a^255 = 1 for all non-zero a
        for a in [1, 0x53, 0xFF]:
            assert _gf256_pow(a, 255) == 1


class TestShamirSplitCombine:
    def test_basic_round_trip(self):
        secret = b"hello"
        shares = split_secret(secret, k=3, n=5)
        assert combine_shares(shares[:3]) == secret

    def test_all_threshold_combinations(self):
        secret = b"longer_secret_32_bytes__________"
        assert len(secret) == 32
        shares = split_secret(secret, k=3, n=5)
        # Any 3 of 5 should reconstruct
        import itertools

        for combo in itertools.combinations(shares, 3):
            assert combine_shares(list(combo)) == secret

    def test_n_shares_long_payload(self):
        secret = bytes(range(200))
        shares = split_secret(secret, k=5, n=7)
        assert combine_shares(shares[:5]) == secret

    def test_max_n_255(self):
        secret = b"x"
        shares = split_secret(secret, k=2, n=255)
        assert len(shares) == 255
        assert combine_shares(shares[:2]) == secret

    def test_n_over_255_raises(self):
        with pytest.raises(ValueError):
            split_secret(b"x", k=2, n=256)

    def test_k_zero_raises(self):
        with pytest.raises(ValueError):
            split_secret(b"x", k=0, n=3)

    def test_k_greater_than_n_raises(self):
        with pytest.raises(ValueError):
            split_secret(b"x", k=5, n=3)

    def test_shares_have_unique_ids(self):
        shares = split_secret(b"secret", k=2, n=5)
        ids = [sid for sid, _ in shares]
        assert len(ids) == len(set(ids))
        assert ids == [1, 2, 3, 4, 5]

    def test_share_lengths_match_secret(self):
        secret = b"12345678"
        shares = split_secret(secret, k=2, n=3)
        for _, sb in shares:
            assert len(sb) == len(secret)

    def test_inconsistent_share_lengths_raises(self):
        with pytest.raises(ValueError):
            combine_shares([(1, b"ab"), (2, b"abc")])

    def test_empty_shares_raises(self):
        with pytest.raises(ValueError):
            combine_shares([])
