"""SIT-tail carrier compatibility implementation.

A packed SIT entry occupies 74 bytes: two bytes for vblocks, a 64-byte
validity bitmap and an eight-byte mtime. Fifty-five entries occupy 4070
bytes of a 4096-byte block, leaving a 26-byte tail. This arithmetic alone
does not establish that every implementation ignores or preserves those bytes.

The native CLI and E1--E4 use make_technique's checkpoint-selected,
transactional path, limited to 64 selected SIT blocks (1664 raw bytes in
the archived geometry). The class below retains a legacy physical-half
scan for mock compatibility; it does not resolve per-block version bits.
No universal invisibility or persistence claim is made. Native payload
readback and restoration require the committed transaction sidecar.
"""

import struct
from typing import cast

from ..parser.structures import F2FS_BLKSIZE
from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload, parse_framed_payload

SIT_ENTRY_SIZE = 74
SIT_ENTRIES_PER_BLOCK = F2FS_BLKSIZE // SIT_ENTRY_SIZE  # 55
SIT_USED_BYTES = SIT_ENTRIES_PER_BLOCK * SIT_ENTRY_SIZE  # 4070
SIT_SLACK_PER_BLOCK = F2FS_BLKSIZE - SIT_USED_BYTES  # 26


class SITSlack(BaseTechnique):
    """Hides data in the unused 26-byte padding at the end of each SIT block."""

    name = "SIT Slack"
    region = "SIT"

    def _sit_block_count(self) -> int:
        bps = 2 ** cast(int, self.image.sb.log_blocks_per_seg)
        # Legacy physical-half scan; native planning selects blocks by version bits.
        return int((cast(int, self.image.sb.segment_count_sit) * bps) // 2)

    def capacity(self) -> int:
        """Return total slack bytes across all active SIT blocks."""
        return self._sit_block_count() * SIT_SLACK_PER_BLOCK

    def write(self, payload: bytes) -> int:
        """Embed length-prefixed payload into SIT block slack regions."""
        cap = self.capacity()
        framed_len = len(payload) + FRAME_HEADER_LEN
        if framed_len > cap:
            raise ValueError(
                f"Payload ({len(payload)} B + {FRAME_HEADER_LEN} B framing = "
                f"{framed_len} B) exceeds SIT slack capacity ({cap} B)."
            )

        remaining = bytearray(frame_payload(payload))
        written = 0

        for idx in range(self._sit_block_count()):
            if not remaining:
                break
            blkaddr = self.image.sit_blkaddr + idx
            raw = bytearray(self.image.read_block(blkaddr))
            chunk = bytes(remaining[:SIT_SLACK_PER_BLOCK])
            raw[SIT_USED_BYTES : SIT_USED_BYTES + len(chunk)] = chunk
            written += len(chunk)
            del remaining[:SIT_SLACK_PER_BLOCK]
            self.image.write_block(blkaddr, bytes(raw))

        return written

    def read(self) -> bytes:
        """Reconstruct payload from SIT block slack regions."""
        collected = bytearray()
        cap = self.capacity()

        for idx in range(self._sit_block_count()):
            blkaddr = self.image.sit_blkaddr + idx
            raw = self.image.read_block(blkaddr)
            collected.extend(raw[SIT_USED_BYTES:])

            if len(collected) >= FRAME_HEADER_LEN:
                length = struct.unpack_from("<I", collected, 0)[0]
                if 0 < length <= cap and len(collected) >= FRAME_HEADER_LEN + length:
                    return parse_framed_payload(bytes(collected), cap)

        return parse_framed_payload(bytes(collected), cap)

    def clear(self) -> None:
        """Zero-fill all SIT block slack regions."""
        for idx in range(self._sit_block_count()):
            blkaddr = self.image.sit_blkaddr + idx
            raw = bytearray(self.image.read_block(blkaddr))
            raw[SIT_USED_BYTES:] = bytes(SIT_SLACK_PER_BLOCK)
            self.image.write_block(blkaddr, bytes(raw))
