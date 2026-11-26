"""Orphan carrier compatibility implementation.

The native path uses a real selected-checkpoint orphan area only when its
flag and pack bounds identify one. It reads the active entry count at byte
4088 and may plan inode slots beyond that count. No active orphan area was
present in the archived n=10 corpus, so its carrier trials were unavailable.
The implementation alone does not establish capacity or successful recovery
in that corpus.

The class below preserves a legacy fixed-offset mock layout, including its
legacy footer-count offset. Do not use that layout as an on-disk specification.
Native CLI and E1--E4 select the transactional implementation through
make_technique; readback/restoration require the committed sidecar.
"""

import struct
from typing import cast

from ..parser.structures import F2FS_BLKSIZE
from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload

ORPHAN_ENTRIES_MAX = 1020
ORPHAN_ENTRY_SIZE = 4  # one inode number = uint32
ORPHAN_PAYLOAD_BYTES = ORPHAN_ENTRIES_MAX * ORPHAN_ENTRY_SIZE  # 4080
ORPHAN_FOOTER_SIZE = 16  # count(4) + reserved(8) + checksum(4)
ORPHAN_FOOTER_OFFSET = F2FS_BLKSIZE - ORPHAN_FOOTER_SIZE


class OrphanInodeMisuse(BaseTechnique):
    """
    Stores payload in orphan inode entry slots beyond the active count
    recorded in the orphan block footer.
    """

    name = "Orphan Inode Misuse"
    region = "Orphan"

    def _orphan_blkaddr(self) -> int:
        """Legacy/mock fixed address; native code validates orphan-pack bounds."""
        return self.image.cp_blkaddr + 1

    def capacity(self) -> int:
        """Bytes available in orphan entry slots beyond the active count."""
        raw = self.image.read_block(self._orphan_blkaddr())
        count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]
        available = max(0, ORPHAN_ENTRIES_MAX - count)
        return cast(int, available * ORPHAN_ENTRY_SIZE)

    def write(self, payload: bytes) -> int:
        """Embed payload in orphan inode slots beyond the active count."""
        blkaddr = self._orphan_blkaddr()
        raw = bytearray(self.image.read_block(blkaddr))
        count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]

        start_byte = count * ORPHAN_ENTRY_SIZE
        available = ORPHAN_PAYLOAD_BYTES - start_byte

        framed = frame_payload(payload)
        if len(framed) > available:
            raise ValueError(
                f"Payload+header ({len(framed)} B) exceeds available orphan "
                f"slot space ({available} B after {count} active entries)."
            )
        raw[start_byte : start_byte + len(framed)] = framed
        self.image.write_block(blkaddr, bytes(raw))
        return len(payload)

    def read(self) -> bytes:
        """Extract payload from orphan inode slots beyond the active count."""
        blkaddr = self._orphan_blkaddr()
        raw = self.image.read_block(blkaddr)
        count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]

        start_byte = count * ORPHAN_ENTRY_SIZE
        length_bytes = raw[start_byte : start_byte + FRAME_HEADER_LEN]
        if len(length_bytes) < FRAME_HEADER_LEN:
            return b""
        length = struct.unpack_from("<I", length_bytes)[0]
        if length == 0 or start_byte + FRAME_HEADER_LEN + length > ORPHAN_PAYLOAD_BYTES:
            return b""
        payload_start = start_byte + FRAME_HEADER_LEN
        return bytes(raw[payload_start : payload_start + length])

    def clear(self) -> None:
        """Zero-fill orphan inode slots beyond the active count."""
        blkaddr = self._orphan_blkaddr()
        raw = bytearray(self.image.read_block(blkaddr))
        count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]
        start_byte = count * ORPHAN_ENTRY_SIZE
        raw[start_byte:ORPHAN_PAYLOAD_BYTES] = bytes(ORPHAN_PAYLOAD_BYTES - start_byte)
        self.image.write_block(blkaddr, bytes(raw))
