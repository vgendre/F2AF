"""
f2af.crypto.engine
==================
Authenticated encryption and secret-sharing engine for f2af payloads.

Components
----------
1. AES-256-GCM authenticated encryption (primary payload cipher)
2. PBKDF2-HMAC-SHA256 key derivation (100,000 iterations, NIST SP 800-132)
3. Shamir's Secret Sharing over GF(2^8) using the Rijndael irreducible
   polynomial x^8 + x^4 + x^3 + x + 1 (0x11B) — identical to AES's
   underlying field, widely used in cryptographic secret-sharing schemes.

Wire format (AES-256-GCM encrypted blob)
----------------------------------------
Offset  Len   Field
     0   16   KDF salt         (random per session)
    16   12   AES-GCM nonce    (random per encryption)
    28   16   AES-GCM auth tag (computed by AES-GCM)
    44    n   Ciphertext (same length as plaintext)
Total: 44 + n bytes

Shamir Secret Sharing (SSS) — GF(2^8)
--------------------------------------
Splits a secret byte array into n shares such that any k shares can
reconstruct the secret, but fewer than k shares reveal nothing. We use
GF(2^8) with the Rijndael irreducible polynomial (0x11B) for byte-wise
arithmetic, with 255 nonzero share x-coordinates; x=0 encodes the secret. For payloads longer than 1 byte, we apply SSS byte-wise.

References
----------
- NIST SP 800-38D  : AES-GCM specification
- NIST SP 800-132  : PBKDF2 recommendation
- RFC 8018         : PKCS#5 PBKDF2
- Shamir (1979)    : "How to share a secret", CACM 22(11):612-613
- FIPS 197         : AES (for Rijndael polynomial 0x11B)
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------------------
# AES-256-GCM constants
# ---------------------------------------------------------------------------
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = SALT_LEN + NONCE_LEN + TAG_LEN  # 44 bytes

# Fixed lab parameter. NIST SP 800-132 (2010), section 5.2, recommends at
# least 1000 iterations and as many as acceptable for the application. This
# minimum is not a contemporary deployment-strength assessment; the study did
# not evaluate password resistance or deployment suitability.
PBKDF2_ITERATIONS = 100_000
KEY_LEN = 32  # 256 bits

# ---------------------------------------------------------------------------
# Shamir Secret Sharing — GF(2^8) with Rijndael polynomial
# ---------------------------------------------------------------------------
# The AES (Rijndael) irreducible polynomial: x^8 + x^4 + x^3 + x + 1 = 0x11B.
# We use this standard polynomial for GF(2^8) arithmetic in Shamir's scheme.
GF256_IRREDUCIBLE = 0x11B

# Maximum number of shares producible by split_secret().
# GF(2^8) has exactly 255 non-zero elements; x=0 is reserved for the
# secret itself (Shamir's scheme recovers the polynomial at x=0), so
# only x=1..255 are available as share x-coordinates.
# Exposed as a module constant so CLI and tests can reference it by name
# instead of re-deriving the bound.
MAX_SHAMIR_SHARES = 255


def _gf256_mul(a: int, b: int) -> int:
    """Multiply two GF(2^8) elements using the Rijndael polynomial."""
    p = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= GF256_IRREDUCIBLE & 0xFF
        b >>= 1
    return p & 0xFF


def _gf256_pow(base: int, exp: int) -> int:
    """GF(2^8) exponentiation via repeated squaring."""
    result = 1
    b = base & 0xFF
    e = exp
    while e > 0:
        if e & 1:
            result = _gf256_mul(result, b)
        b = _gf256_mul(b, b)
        e >>= 1
    return result


def _gf256_inv(a: int) -> int:
    """GF(2^8) multiplicative inverse via Fermat's little theorem: a^(254)."""
    if a == 0:
        raise ZeroDivisionError("GF(2^8) inverse of 0 is undefined")
    return _gf256_pow(a, 254)


def _eval_poly_gf256(coeffs: list[int], x: int) -> int:
    """Horner's method evaluation of polynomial at x in GF(2^8)."""
    result = 0
    for c in reversed(coeffs):
        result = _gf256_mul(result, x) ^ c
    return result


def _lagrange_interpolate_gf256(shares: list[tuple[int, int]], x: int = 0) -> int:
    """
    Reconstruct the polynomial value at x (default: secret at x=0) using
    Lagrange interpolation in GF(2^8).
    """
    result = 0
    for i, (xi, yi) in enumerate(shares):
        numerator = 1
        denominator = 1
        for j, (xj, _) in enumerate(shares):
            if i == j:
                continue
            numerator = _gf256_mul(numerator, x ^ xj)
            denominator = _gf256_mul(denominator, xi ^ xj)
        term = _gf256_mul(yi, _gf256_mul(numerator, _gf256_inv(denominator)))
        result ^= term
    return result


def split_secret(secret: bytes, k: int, n: int) -> list[tuple[int, bytes]]:
    """
    Split `secret` into `n` Shamir shares such that any `k` can reconstruct
    the original. Operates byte-wise in GF(2^8) with the Rijndael polynomial.

    Parameters
    ----------
    secret : bytes
        The secret to split.
    k : int
        Threshold — minimum number of shares required to reconstruct (k <= n).
    n : int
        Total number of shares to produce (n <= 255).

    Returns
    -------
    list[tuple[int, bytes]]
        List of (share_id, share_bytes) tuples. share_id is the x-coordinate
        (1..n); share_bytes is the y-coordinate byte-string of same length
        as `secret`.

    Raises
    ------
    ValueError
        If k < 1, n < k, or n > 255.
    """
    if k < 1:
        raise ValueError("k must be >= 1")
    if n < k:
        raise ValueError("n must be >= k")
    if n > MAX_SHAMIR_SHARES:
        raise ValueError(
            f"n must be <= {MAX_SHAMIR_SHARES} (GF(2^8) supports at most "
            f"{MAX_SHAMIR_SHARES} non-zero share x-coordinates)."
        )

    shares: list[list[int]] = [[] for _ in range(n)]
    for byte in secret:
        # Random polynomial of degree k-1 with constant term = secret byte
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(k - 1)]
        for i in range(n):
            x = i + 1  # x-coordinates 1..n (never 0, which is the secret)
            y = _eval_poly_gf256(coeffs, x)
            shares[i].append(y)

    return [(i + 1, bytes(shares[i])) for i in range(n)]


def combine_shares(shares: Iterable[tuple[int, bytes]]) -> bytes:
    """
    Reconstruct the original secret from k or more Shamir shares.

    Parameters
    ----------
    shares : iterable of (int, bytes)
        (share_id, share_bytes) tuples. At least k shares are required.

    Returns
    -------
    bytes
        Reconstructed secret.

    Raises
    ------
    ValueError
        If fewer than 1 share is given, or shares have inconsistent length.
    """
    shares_list = list(shares)
    if not shares_list:
        raise ValueError("At least one share required")

    share_len = len(shares_list[0][1])
    for sid, sb in shares_list:
        if len(sb) != share_len:
            raise ValueError("All shares must have the same byte length")

    secret = bytearray(share_len)
    for byte_index in range(share_len):
        points = [(sid, sb[byte_index]) for sid, sb in shares_list]
        secret[byte_index] = _lagrange_interpolate_gf256(points, x=0)
    return bytes(secret)


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------


def _derive_key(passphrase: str | bytes, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from passphrase + salt using PBKDF2-HMAC-SHA256."""
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase)


def encrypt(plaintext: bytes, passphrase: str | bytes) -> bytes:
    """
    Encrypt `plaintext` with AES-256-GCM using a passphrase.

    Returns wire-format blob: salt || nonce || tag || ciphertext.
    """
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    ciphertext = ct_with_tag[:-TAG_LEN]
    tag = ct_with_tag[-TAG_LEN:]
    return salt + nonce + tag + ciphertext


def decrypt(blob: bytes, passphrase: str | bytes) -> bytes:
    """
    Decrypt an f2af AES-256-GCM wire-format blob.

    Raises
    ------
    ValueError
        If the blob is too short to contain a valid header.
    cryptography.exceptions.InvalidTag
        If authentication fails (wrong passphrase or tampered ciphertext).
    """
    if len(blob) < HEADER_LEN:
        raise ValueError(f"Blob too short: expected at least {HEADER_LEN} bytes, got {len(blob)}.")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN : SALT_LEN + NONCE_LEN]
    tag = blob[SALT_LEN + NONCE_LEN : HEADER_LEN]
    ciphertext = blob[HEADER_LEN:]
    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, associated_data=None)


def overhead() -> int:
    """Return the fixed per-blob overhead in bytes (salt + nonce + tag)."""
    return HEADER_LEN


__all__ = [
    "encrypt",
    "decrypt",
    "overhead",
    "split_secret",
    "combine_shares",
    "SALT_LEN",
    "NONCE_LEN",
    "TAG_LEN",
    "HEADER_LEN",
    "PBKDF2_ITERATIONS",
    "KEY_LEN",
    "GF256_IRREDUCIBLE",
    "MAX_SHAMIR_SHARES",
]
