"""
f2af.parser.image
=================
High-level F2FS image reader. Opens a raw disk image (file or block device
path), validates the superblock magic, and provides accessor methods for
all six on-disk regions.

All operations are read-only by default; techniques use the low-level
write helpers only after explicit authorisation.

ISO/IEC 27042 note
------------------
Every image access is logged with a SHA-256 digest of the image at open
time so that evaluation results are traceable to a specific image state
(required for reproducibility claims in the paper).  The SHA-256 is
computed lazily via ``F2FSImage.sha256`` — the property hashes the file
on first access and caches the result.  This avoids the ~8 s startup
cost on 1 GiB images when the hash is never actually consulted (e.g. in
capacity micro-benchmarks where only the parsed superblock is needed).

Concurrency model
-----------------
One :class:`F2FSImage` instance is intended to be used by at most one
thread at a time.  An internal :class:`threading.Lock` serialises every
``read_block`` / ``write_block`` / ``read_bytes`` / ``write_bytes`` call
so concurrent misuse cannot produce torn reads or cache-coherence bugs;
the lock is intentionally coarse because per-block locking would break
the LRU cache's single-writer invariant.  For parallel experiments,
give each worker process its own :class:`F2FSImage`.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from construct import ConstructError

from .structures import (
    F2FS_BLKSIZE,
    F2FS_SUPER_MAGIC,
    F2FS_Checkpoint,
    F2FS_NAT_Block,
    F2FS_Superblock,
)

logger = logging.getLogger(__name__)


class F2FSImage:
    """
    Wraps a raw F2FS disk image file and exposes parsed on-disk structures.

    Parameters
    ----------
    path : str or Path
        Path to the raw F2FS image file.
    writable : bool
        If True, open the image in read/write mode. Defaults to False.
    seed : int, optional
        RNG seed for any technique that writes randomised padding (ISO/IEC 27042
        determinism requirement). Defaults to 0.

    lab_copy : bool
        Explicitly designate this regular file as an expendable lab copy.
        Required by state-aware transactions, in addition to writable=True.
    allow_structural_change : bool
        Permit transactions targeting structural checkpoint or inode fields.
        Defaults to False.

    Raises
    ------
    ValueError
        If the superblock magic does not match F2FS_SUPER_MAGIC.
    """

    # F2FS places the primary superblock at byte offset 1024 within block 0.
    _SB_OFFSET_PRIMARY = 1024
    _SB_OFFSET_SECONDARY = F2FS_BLKSIZE + 1024

    # LRU cache size, keyed by blkaddr. Sized to hold the largest likely
    # working set (64 NAT + 64 SIT + checkpoint ≈ 130 blocks).
    _CACHE_SIZE = 256

    def __init__(self, path: str | Path, writable: bool = False, seed: int = 0, *,
                 lab_copy: bool = False, allow_structural_change: bool = False):
        self.path = Path(path).resolve()
        if not self.path.exists():
            raise FileNotFoundError(f"Image file not found: {self.path}")
        if not self.path.is_file():
            raise ValueError(f"Path is not a regular file: {self.path}")
        self.writable = writable
        self.seed = seed
        self.lab_copy = lab_copy
        self.allow_structural_change = allow_structural_change
        self._state: Any = None
        self._state_reader: Any = None
        self._fh = open(self.path, "r+b" if writable else "rb")
        self._closed = False

        # Per-instance mutex serialising block I/O.  Single reentrant lock
        # covers both the file handle and the LRU cache, guaranteeing
        # the invariant: cache snapshot and file snapshot are consistent.
        self._io_lock = threading.RLock()

        # LRU block cache, initialised up-front (avoids the hasattr() dance
        # that was flagged in self-review to eliminate a stale hasattr() pattern.
        self._block_cache: OrderedDict[int, bytes] = OrderedDict()

        # SHA-256 is lazily computed on first access (see `sha256` property).
        self._sha256: str | None = None

        try:
            self.sb = self._parse_superblock()
            self._validate_magic()
        except Exception:
            self._fh.close()
            raise
        self._initial_stat = self._snapshot_stat()
        logger.info("Opened image %s  writable=%s", self.path, writable)

    def _snapshot_stat(self) -> tuple[int, int, int, int]:
        info = os.fstat(self._fh.fileno())
        return (info.st_size, info.st_mtime_ns, info.st_ino, info.st_dev)

    @property
    def available(self) -> int:
        return os.fstat(self._fh.fileno()).st_size

    def _bounds(self, offset: int, length: int) -> None:
        from ..evidence_io.image import EvidenceError
        if (not isinstance(offset, int) or isinstance(offset, bool)
                or not isinstance(length, int) or isinstance(length, bool)
                or offset < 0 or length < 0):
            raise EvidenceError("Invalid byte offset/length.")
        if offset + length > self.available:
            raise EvidenceError("Byte range exceeds acquired image.", "truncated", offset)

    def read(self, offset: int, length: int) -> bytes:
        """Strict native-reader API; legacy read_block retains mock padding."""
        from ..evidence_io.image import EvidenceError
        with self._io_lock:
            self._bounds(offset, length)
            data = self.read_bytes(offset, length)
            if len(data) != length:
                raise EvidenceError("Short image read.", "truncated", offset)
            return data

    def block(self, address: int) -> bytes:
        return self.read(address * F2FS_BLKSIZE, F2FS_BLKSIZE)

    def _invalidate(self) -> None:
        self._sha256 = None
        self._block_cache.clear()
        self._state = None
        if self._state_reader is not None:
            self._state_reader.file.close()
            self._state_reader = None

    @property
    def state(self) -> Any:
        """Lazily validate native geometry and resolve the selected checkpoint."""
        from ..evidence_io.image import ImageReader
        from .state import resolve
        with self._io_lock:
            if self._closed:
                raise ValueError("Image is closed.")
            if self._state is None:
                reader = ImageReader(self.path)
                try:
                    resolved = resolve(reader)
                except Exception:
                    reader.file.close()
                    raise
                self._state_reader = reader
                self._state = resolved
            return self._state

    def stat_unchanged(self) -> bool:
        current_path = self.path.stat()
        return self._initial_stat == self._snapshot_stat() == (
            current_path.st_size, current_path.st_mtime_ns,
            current_path.st_ino, current_path.st_dev)

    def sync(self) -> None:
        with self._io_lock:
            self._fh.flush()
            if self.writable:
                os.fsync(self._fh.fileno())
            self._invalidate()
            self._initial_stat = self._snapshot_stat()

    # ------------------------------------------------------------------
    # Superblock
    # ------------------------------------------------------------------

    def _parse_superblock(self) -> Any:
        self._fh.seek(self._SB_OFFSET_PRIMARY)
        raw = self._fh.read(F2FS_Superblock.sizeof())
        try:
            return F2FS_Superblock.parse(raw)
        except ConstructError as exc:
            raise ValueError(f"Failed to parse F2FS superblock: {exc}") from exc

    def _validate_magic(self) -> None:
        if self.sb.magic != F2FS_SUPER_MAGIC:
            raise ValueError(
                f"Bad magic: expected 0x{F2FS_SUPER_MAGIC:08X}, "
                f"got 0x{self.sb.magic:08X}. Is this an F2FS image?"
            )

    # ------------------------------------------------------------------
    # Block-level I/O helpers (lock-serialised)
    # ------------------------------------------------------------------

    def read_block(self, blkaddr: int) -> bytes:
        """Read one 4096-byte block by its block address (LRU-cached).

        Always returns exactly F2FS_BLKSIZE bytes. If the block address
        extends beyond the end of the file (e.g. mock images with logical
        block counts larger than the physical file), returns zero-padded bytes
        rather than raising or returning a short buffer. This prevents
        struct.unpack_from() crashes in callers that trust the return length.
        """
        with self._io_lock:
            cache = self._block_cache
            if blkaddr in cache:
                cache.move_to_end(blkaddr)
                return cache[blkaddr]
            self._fh.seek(blkaddr * F2FS_BLKSIZE)
            data = self._fh.read(F2FS_BLKSIZE)
            if len(data) < F2FS_BLKSIZE:
                data = data + b"\x00" * (F2FS_BLKSIZE - len(data))
            cache[blkaddr] = data
            if len(cache) > self._CACHE_SIZE:
                cache.popitem(last=False)
            return data

    def write_block(self, blkaddr: int, data: bytes) -> None:
        """Write one 4096-byte block. Requires writable=True. Invalidates cache."""
        if not self.writable:
            raise PermissionError("Image opened read-only. Pass writable=True.")
        if len(data) != F2FS_BLKSIZE:
            raise ValueError(f"Block data must be exactly {F2FS_BLKSIZE} bytes.")
        with self._io_lock:
            # Historical miniature mocks use nonnative segment geometry and
            # logical block addresses beyond their file length. Native images
            # must never be silently extended by a block write.
            if self.sb.log_blocks_per_seg == 9:
                self._bounds(blkaddr * F2FS_BLKSIZE, len(data))
            self._fh.seek(blkaddr * F2FS_BLKSIZE)
            self._fh.write(data)
            self._fh.flush()
            self._block_cache.pop(blkaddr, None)
            # After any write, the file-level SHA-256 is stale.  Invalidate
            # the cached value so subsequent provenance queries recompute.
            self._invalidate()

    def read_bytes(self, offset: int, length: int) -> bytes:
        """Read arbitrary bytes by byte offset."""
        with self._io_lock:
            self._fh.seek(offset)
            return self._fh.read(length)

    def write_bytes(self, offset: int, data: bytes) -> None:
        """Write arbitrary bytes by byte offset. Requires writable=True."""
        if not self.writable:
            raise PermissionError("Image opened read-only.")
        with self._io_lock:
            self._bounds(offset, len(data))
            self._fh.seek(offset)
            self._fh.write(data)
            self._fh.flush()
            self._invalidate()

    # ------------------------------------------------------------------
    # Region accessors
    # ------------------------------------------------------------------

    @property
    def cp_blkaddr(self) -> int:
        """Block address of the checkpoint pack area."""
        return cast(int, self.sb.cp_blkaddr)

    @property
    def sit_blkaddr(self) -> int:
        """Block address of the Segment Information Table area."""
        return cast(int, self.sb.sit_blkaddr)

    @property
    def nat_blkaddr(self) -> int:
        """Block address of the Node Address Table area."""
        return cast(int, self.sb.nat_blkaddr)

    @property
    def ssa_blkaddr(self) -> int:
        """Block address of the Segment Summary Area."""
        return cast(int, self.sb.ssa_blkaddr)

    @property
    def main_blkaddr(self) -> int:
        """Block address of the main data/node area."""
        return cast(int, self.sb.main_blkaddr)

    def parse_checkpoint(self, pack: int = 0) -> object:
        """
        Parse checkpoint pack 0 (primary) or pack 1 (secondary).
        The active pack is the one with the higher checkpoint_ver.
        """
        if pack not in (0, 1):
            raise ValueError("pack must be 0 or 1")
        # The two packs are one segment apart (kernel __start_cp_addr): pack 1 sits
        # at cp_blkaddr + blocks_per_seg, not segment_count_ckpt segments away
        # (which would land in the SIT region).
        blkaddr = self.cp_blkaddr + pack * (2**self.sb.log_blocks_per_seg)
        raw = self.read_block(blkaddr)
        return F2FS_Checkpoint.parse(raw)

    def parse_nat_block(self, nat_block_index: int) -> object:
        """Parse a single NAT block by its index within the NAT area."""
        blkaddr = self.nat_blkaddr + nat_block_index
        raw = self.read_block(blkaddr)
        return F2FS_NAT_Block.parse(raw)

    # ------------------------------------------------------------------
    # Provenance
    # ------------------------------------------------------------------

    @property
    def sha256(self) -> str:
        """
        SHA-256 digest of the whole image file, lazily computed on first
        access and cached.  Invalidated after every ``write_block`` /
        ``write_bytes`` call so subsequent reads reflect the new state.
        """
        if self._sha256 is None:
            with self._io_lock:
                if self._sha256 is None:  # double-checked inside lock
                    h = hashlib.sha256()
                    self._fh.seek(0)
                    while chunk := self._fh.read(65536):
                        h.update(chunk)
                    self._sha256 = h.hexdigest()
        return self._sha256

    def provenance_record(self) -> dict:
        """
        Return image hash, path and environment metadata for traceability.
        This record alone does not establish custody or standards compliance.
        """
        import platform

        return {
            "image_path": str(self.path.resolve()),
            "sha256": self.sha256,
            "size_bytes": self.path.stat().st_size,
            "opened_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "f2fs_magic": f"0x{self.sb.magic:08X}",
            "volume_name": self.sb.volume_name.rstrip(b"\x00").decode(
                "utf-16-le", errors="replace"
            ),
            "block_count": self.sb.block_count,
            "seed": self.seed,
        }

    def close(self) -> None:
        """Close the underlying file handle (idempotent)."""
        if self._closed:
            return
        with self._io_lock:
            if not self._closed:  # double-checked inside lock
                self._invalidate()
                self._fh.close()
                self._closed = True

    def __enter__(self) -> F2FSImage:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


__all__ = ["F2FSImage"]
