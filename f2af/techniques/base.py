"""
f2af.techniques.base
====================
Abstract base class for all anti-forensic technique implementations,
plus the length-prefix framing helpers that every technique uses.

Interface contract
------------------
Every concrete technique exposes exactly four methods with these signatures:

    write(payload: bytes) -> int   # embed; returns bytes written to disk
    read()  -> bytes               # recover raw payload (b"" if absent)
    clear() -> None                # zero-fill all hiding regions
    capacity() -> int              # max storable bytes on this image

The evaluation engine (f2af.evaluation) invokes all techniques uniformly
via this contract, so adding a seventh technique is a matter of
subclassing BaseTechnique and implementing the four methods.

Framing protocol
----------------
All six current techniques use a 4-byte little-endian length prefix in
front of the payload. The helpers below (``frame_payload`` /
``parse_framed_payload``) are exposed here so that a new technique can
adopt the same wire format rather than re-implementing it.

Why a length prefix rather than a sentinel marker: variable-capacity
regions (NAT slack, SIT slack) have no canonical delimiter, and sentinel
bytes can collide with high-entropy AES-GCM ciphertext. A length prefix
is unambiguous and adds only 4 B overhead.

Payload size sentinels
----------------------
- ``length == 0`` is treated as "no payload stored". This means
  zero-length payloads cannot be round-tripped by these techniques. The
  restriction is documented here because it is a design choice (not a
  bug): zero-length payloads are indistinguishable from a clean region,
  and forcing callers to wrap an empty payload (e.g. store 1 B of
  padding) is safer than having ``read()`` return ``b""`` for both
  "absent" and "empty-but-present" cases.

- ``length > capacity()`` is treated as corrupt framing. Implementations
  return ``b""`` in that case rather than raising, so a detector that
  accidentally lands on a live region does not crash.

Concurrency
-----------
F2FSImage.read_block uses a 256-slot LRU cache. All built-in techniques
operate sequentially on a single F2FSImage instance; concurrent access
from multiple threads is NOT supported. A thread that still holds a
bytearray returned by an earlier ``read_block`` will observe stale data
after a concurrent ``write_block`` invalidates the cache entry. If you
parallelise experiments, give each worker its own F2FSImage.
"""

from __future__ import annotations

import struct
import zlib
from abc import ABC, abstractmethod

from ..parser.image import F2FSImage

# ---------------------------------------------------------------------------
# Framing helpers (4-byte length prefix, little-endian)
# ---------------------------------------------------------------------------

FRAME_HEADER_LEN = 4


def frame_payload(payload: bytes) -> bytes:
    """
    Wrap ``payload`` with a 4-byte little-endian length prefix.

    Raises
    ------
    ValueError
        If ``len(payload) == 0`` — zero-length payloads are not supported
        (see "Payload size sentinels" in the module docstring).
    ValueError
        If ``len(payload) > 2**32 - 1`` — length field overflow.
    """
    n = len(payload)
    if n == 0:
        raise ValueError(
            "Zero-length payloads are not supported (the length field "
            "would collide with the 'no payload' sentinel)."
        )
    if n > 0xFFFFFFFF:
        raise ValueError(f"Payload length {n} exceeds 4-byte length field capacity.")
    return struct.pack("<I", n) + payload


def parse_framed_payload(buf: bytes, max_len: int) -> bytes:
    """
    Extract the payload from ``buf`` assuming the first 4 bytes are a
    little-endian length prefix.

    Returns ``b""`` (no payload) if:
      - ``len(buf) < 4`` — not enough bytes for a header
      - ``length == 0`` — "no payload" sentinel
      - ``length > max_len`` — corrupt framing (detector landed on live data)
      - ``len(buf) < 4 + length`` — truncated

    This helper never raises; it is used by ``read()`` in every technique
    and must degrade gracefully on clean or corrupted regions.
    """
    if len(buf) < FRAME_HEADER_LEN:
        return b""
    (length,) = struct.unpack_from("<I", buf, 0)
    if length == 0 or length > max_len:
        return b""
    if len(buf) < FRAME_HEADER_LEN + length:
        return b""
    return bytes(buf[FRAME_HEADER_LEN : FRAME_HEADER_LEN + length])


def payload_crc32(payload: bytes) -> int:
    """
    Compute the CRC-32 (ISO 3309 / ITU-T V.42 polynomial 0x04C11DB7) of
    ``payload`` as an unsigned 32-bit integer.

    This is intentionally a separate helper rather than being wired into
    ``frame_payload``: techniques with only 4 B of framing budget (NAT
    null-entry slots) cannot afford an 8-B framed-plus-CRC header without
    reducing effective capacity. Consumers of the framework that need
    integrity verification (e.g. the CLI when writing an AES-GCM blob)
    should call ``payload_crc32`` on the plaintext and append it to the
    payload before calling ``write``. AES-GCM's own authentication tag
    covers the ciphertext, so this CRC is a belt-and-braces defensive
    measure useful only when hiding *plaintext* payloads in lab
    experiments.
    """
    return zlib.crc32(payload) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class BaseTechnique(ABC):
    """
    Abstract base class for F2FS anti-forensic hiding techniques.

    Parameters
    ----------
    image : F2FSImage
        The target F2FS image (must be opened with writable=True for
        ``write`` / ``clear``).
    seed : int
        Deterministic RNG seed (ISO/IEC 27042 reproducibility requirement).
        Unused by most techniques; reserved for future mimicry variants
        that introduce randomised padding.
    """

    #: Human-readable name used in evaluation reports and CASE ontology export.
    name: str = "unnamed"

    #: Target on-disk region — one of:
    #: NAT, SIT, Checkpoint, Orphan, NodePage, Segment.
    region: str = "unknown"

    def __init__(self, image: F2FSImage, seed: int = 0):
        self.image = image
        self.seed = seed

    @abstractmethod
    def write(self, payload: bytes) -> int:
        """Embed payload into the target region. Returns bytes written."""

    @abstractmethod
    def read(self) -> bytes:
        """Extract raw bytes from the target region. Returns b'' if absent."""

    @abstractmethod
    def clear(self) -> None:
        """Zero-fill the target region."""

    @abstractmethod
    def capacity(self) -> int:
        """Return maximum storable bytes for this technique on this image."""

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} region={self.region!r} image={self.image.path.name!r}>"


__all__ = [
    "BaseTechnique",
    "FRAME_HEADER_LEN",
    "frame_payload",
    "parse_framed_payload",
    "payload_crc32",
]
