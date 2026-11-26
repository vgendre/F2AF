"""Checkpoint carrier compatibility implementation.

F2FS maintains two checkpoint packs. The native path resolves validity and
checkpoint-version ordering before selecting a nonselected valid pack.
The planned 4010-byte region beginning at byte 86 includes structural
header fields; it is not a guaranteed reserved or harmless slack region.
Writes may invalidate a fallback copy and require explicit structural-change
permission. The four-byte frame leaves at most 4006 prepared payload bytes.

The class below retains the legacy version-only selection heuristic and
stability_excluded attribute. Native CLI and E1--E4 use make_technique's
transactional path instead; the archived E2 study includes checkpoint cases.
It records recovery after completed fsck and truncation-proxy events, with
mount/GC setup failures unscored. No automatic-erasure or event-independent
survival claim is established. Native readback requires a transaction record.
"""

import struct
from typing import cast

from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload

# Byte offsets within a checkpoint block
# ---------------------------------------
# CP_VER_OFFSET:       checkpoint_ver field (bytes 0-7); read from BOTH packs to
#                      identify which is stale (lower version = stale).
#
# Legacy byte-86 region includes structural header fields, not guaranteed slack.
# Native planning validates candidate state and requires structural-change permission.
# 4010 raw bytes include the four-byte frame, leaving 4006 prepared payload bytes.
CP_VER_OFFSET = 0
CP_RESERVED_OFFSET = 86
CP_RESERVED_SIZE = 4010


class CheckpointAbuse(BaseTechnique):
    """Legacy checkpoint carrier; native selection dispatches to transactions."""

    name = "Checkpoint Abuse"
    region = "Checkpoint"
    stability_excluded = True  # Legacy compatibility flag; native E2 includes checkpoint.

    def _blocks_per_seg(self) -> int:
        return int(2 ** cast(int, self.image.sb.log_blocks_per_seg))

    def _pack_blkaddr(self, pack: int) -> int:
        # The two checkpoint packs are exactly one segment apart, matching the
        # kernel's __start_cp_addr(): pack 0 at cp_blkaddr, pack 1 at
        # cp_blkaddr + blocks_per_seg. (The earlier segment_count_ckpt multiplier
        # overshot the CP area into the SIT region; see fs/f2fs/f2fs.h.)
        return int(self.image.cp_blkaddr + pack * self._blocks_per_seg())

    def _cp_ver(self, pack: int) -> int:
        """Read checkpoint_ver for pack 0 or 1 directly via struct."""
        blkaddr = self._pack_blkaddr(pack)
        raw = self.image.read_block(blkaddr)
        return int(struct.unpack_from("<Q", raw, CP_VER_OFFSET)[0])

    def _stale_pack(self) -> int:
        """Return 0 or 1: the pack with the lower checkpoint_ver (stale).

        F2FS semantics: the pack with the strictly higher version is active.
        On a tie (e.g. fresh images where both packs have ver=0), pack 1 is
        treated as stale so this legacy heuristic targets pack 1. This
        heuristic alone does not establish that writing the pack is safe.
        """
        v0 = self._cp_ver(0)
        v1 = self._cp_ver(1)
        return 0 if v0 < v1 else 1

    def capacity(self) -> int:
        """Total bytes in the reserved field (CP_RESERVED_SIZE = 4010).

        Consistent with all other technique capacity() definitions:
        capacity() = total hiding space including the 4-byte frame header.
        Maximum writable payload = capacity() - FRAME_HEADER_LEN = 4006 bytes.
        """
        return CP_RESERVED_SIZE  # 4010

    def write(self, payload: bytes) -> int:
        """Embed payload into the stale checkpoint pack reserved field."""
        framed_len = len(payload) + FRAME_HEADER_LEN
        if framed_len > CP_RESERVED_SIZE:
            raise ValueError(
                f"Payload ({len(payload)} bytes) exceeds capacity "
                f"({CP_RESERVED_SIZE - FRAME_HEADER_LEN} bytes usable after "
                f"{FRAME_HEADER_LEN}-byte frame header)."
            )
        framed = frame_payload(payload)

        stale = self._stale_pack()
        blkaddr = self._pack_blkaddr(stale)
        raw = bytearray(self.image.read_block(blkaddr))

        raw[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + len(framed)] = framed
        self.image.write_block(blkaddr, bytes(raw))
        return len(payload)

    def read(self) -> bytes:
        """Extract payload bytes from the stale checkpoint pack reserved field."""
        stale = self._stale_pack()
        blkaddr = self._pack_blkaddr(stale)
        raw = self.image.read_block(blkaddr)

        header = raw[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + FRAME_HEADER_LEN]
        if len(header) < FRAME_HEADER_LEN:
            return b""
        length = struct.unpack_from("<I", header)[0]
        max_payload = CP_RESERVED_SIZE - FRAME_HEADER_LEN
        if length == 0 or length > max_payload:
            return b""
        start = CP_RESERVED_OFFSET + FRAME_HEADER_LEN
        return bytes(raw[start : start + length])

    def clear(self) -> None:
        """Zero-fill the reserved field in the stale checkpoint pack."""
        stale = self._stale_pack()
        blkaddr = self._pack_blkaddr(stale)
        raw = bytearray(self.image.read_block(blkaddr))
        raw[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + CP_RESERVED_SIZE] = bytes(CP_RESERVED_SIZE)
        self.image.write_block(blkaddr, bytes(raw))
