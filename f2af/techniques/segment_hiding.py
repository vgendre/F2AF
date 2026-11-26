"""Segment carrier compatibility implementation.

SIT-invalid blocks can contain residual data or may never have been allocated;
an invalid bit does not establish a deletion history. Later allocation or
cleaning can overwrite their contents. No uniform garbage-collection outcome
or indistinguishability from benign residual data is established here.

The class below retains a legacy first-block/low-count heuristic for mocks.
The native CLI and E1--E4 use make_technique's selected-state transaction plan:
exclude current segments, require a consistent SIT count/bitmap, choose one
explicitly invalid block per candidate low-count segment, and scan at most
4096 main segments. Raw capacity is 4096 bytes per planned block, including
framing. Native readback requires its committed transaction sidecar.

The archived study recovered segment payloads after completed fsck and
truncation-proxy events. Mount and GC setup failed; D2 did not inspect payload
content in these blocks and missed the evaluated segment cases.
"""

import struct
from typing import cast

from ..parser.image import F2FSImage
from ..parser.structures import F2FS_BLKSIZE
from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload, parse_framed_payload

VALIDITY_THRESHOLD = 0.10  # segments with <10 % valid blocks are candidates
BLOCKS_PER_SEGMENT = 512  # default for 2 MiB segments


class SegmentHiding(BaseTechnique):
    """Hides encrypted payloads in blocks of low-validity (orphaned) F2FS segments."""

    name = "Segment Hiding"
    region = "Segment"

    def __init__(self, image: F2FSImage, seed: int = 0):
        super().__init__(image, seed)
        self._cached_candidates: list[int] | None = None

    def _candidate_segments(self) -> list[int]:
        """
        Return list of segment numbers with validity below
        ``VALIDITY_THRESHOLD``.  Result is cached on first call —
        ``capacity()``, ``write()``, and ``read()`` all invoke this, so
        the SIT scan runs only once per technique instance.
        """
        if self._cached_candidates is not None:
            return self._cached_candidates
        candidates: list[int] = []
        sit_block_count = (
            cast(int, self.image.sb.segment_count_sit)
            * (2 ** cast(int, self.image.sb.log_blocks_per_seg))
            // 2
        )

        seg_idx = 0
        SIT_ENTRY_SIZE = 74
        SIT_ENTRIES_PER_BLOCK = F2FS_BLKSIZE // SIT_ENTRY_SIZE

        for blk_idx in range(sit_block_count):
            blkaddr = self.image.sit_blkaddr + blk_idx
            raw = self.image.read_block(blkaddr)

            for e in range(SIT_ENTRIES_PER_BLOCK):
                if seg_idx >= cast(int, self.image.sb.segment_count_main):
                    break
                off = e * SIT_ENTRY_SIZE
                # lower 10 bits of vblocks count valid blocks in this segment
                vblocks = struct.unpack_from("<H", raw, off)[0] & 0x3FF
                validity = vblocks / BLOCKS_PER_SEGMENT
                if validity < VALIDITY_THRESHOLD:
                    candidates.append(seg_idx)
                seg_idx += 1

        self._cached_candidates = candidates
        return candidates

    def capacity(self) -> int:
        """Return total bytes available across all low-validity candidate segments.

        write() and read() access one block per candidate segment; capacity
        therefore equals len(candidates) × F2FS_BLKSIZE (4096 B each).
        """
        candidates = self._candidate_segments()
        return len(candidates) * F2FS_BLKSIZE

    def write(self, payload: bytes) -> int:
        """Write length-prefixed payload into the first block of each candidate segment."""
        cap = self.capacity()
        framed_len = len(payload) + FRAME_HEADER_LEN
        if framed_len > cap:
            raise ValueError(
                f"Payload ({len(payload)} B + {FRAME_HEADER_LEN} B framing = "
                f"{framed_len} B) exceeds segment hiding capacity ({cap} B "
                f"across {len(self._candidate_segments())} candidate segments)."
            )
        remaining = bytearray(frame_payload(payload))
        written = 0

        # Snapshot candidates up front.  After the first write, validity
        # counters within the target segments change, and a naive
        # re-invocation of ``_candidate_segments()`` would skip those
        # we have just written to.  We intentionally hold the pre-write
        # snapshot for the duration of a single write() call.
        candidates = list(self._candidate_segments())

        for seg_no in candidates:
            if not remaining:
                break
            blkaddr = self.image.main_blkaddr + seg_no * BLOCKS_PER_SEGMENT
            block_data = bytes(remaining[:F2FS_BLKSIZE]).ljust(F2FS_BLKSIZE, b"\x00")
            self.image.write_block(blkaddr, block_data)
            n = min(F2FS_BLKSIZE, len(remaining))
            written += n
            del remaining[:F2FS_BLKSIZE]

        # Post-write: the target segments no longer satisfy the
        # "< VALIDITY_THRESHOLD" predicate as viewed by the SIT bitmap
        # (their content changed even though the kernel's validity
        # counters did not).  Invalidate so capacity() and read()
        # re-scan fresh state if reused on this instance.
        self._invalidate_candidate_cache()
        return written

    def _invalidate_candidate_cache(self) -> None:
        """Drop the cached candidate-segment list so the next query re-scans SIT."""
        self._cached_candidates = None

    def read(self) -> bytes:
        """Reconstruct payload from candidate segment first blocks."""
        collected = bytearray()
        cap = self.capacity()

        for seg_no in self._candidate_segments():
            blkaddr = self.image.main_blkaddr + seg_no * BLOCKS_PER_SEGMENT
            raw = self.image.read_block(blkaddr)
            collected.extend(raw)
            if len(collected) >= FRAME_HEADER_LEN:
                length = struct.unpack_from("<I", collected, 0)[0]
                if 0 < length <= cap and len(collected) >= FRAME_HEADER_LEN + length:
                    return parse_framed_payload(bytes(collected), cap)

        return parse_framed_payload(bytes(collected), cap)

    def clear(self) -> None:
        """Zero-fill the first block of every candidate segment."""
        for seg_no in self._candidate_segments():
            blkaddr = self.image.main_blkaddr + seg_no * BLOCKS_PER_SEGMENT
            self.image.write_block(blkaddr, bytes(F2FS_BLKSIZE))
