"""Inode-address carrier compatibility implementation.

Zero inode address fields are live structural metadata, not harmless unused
space. Their interpretation depends on inline flags, extra attributes and
allocation state; nonzero writes can trigger fsck errors or corrupt pointers.

The class below retains a legacy fixed-layout length heuristic for mocks.
Its address-length discriminator has no measured population precision.
The native CLI and E1--E4 use make_technique's selected-state plan and
transaction-assisted readback, accounting for supported inode layouts and
requiring structural-change permission. Archived native node-page fsck and
truncation-proxy trials failed before recovery scoring. No mount safety or
persistence guarantee is established.
"""

from __future__ import annotations

import struct

from ..parser.image import F2FSImage
from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload

NULL_ADDR = 0x00000000
I_ADDR_COUNT = 923
# Byte offset of i_addr[0] within the inode node page.
# Kernel struct f2fs_inode is __packed; offset = sum of fixed fields before the
# i_addr union: mode(2)+advise(1)+inline(1)+uid(4)+gid(4)+links(4)+size(8)+
# blocks(8)+atime(8)+ctime(8)+mtime(8)+atime_nsec(4)+ctime_nsec(4)+
# mtime_nsec(4)+generation(4)+union_depth(4)+xattr_nid(4)+flags(4)+pino(4)+
# namelen(__le32=4)+name(255)+dir_level(1)+i_ext(12) = 360.
# Verified against Linux 6.19.14 include/linux/f2fs_fs.h.
I_ADDR_OFFSET = 360
I_ADDR_MAX_BYTES = I_ADDR_COUNT * 4  # 3692  — absolute upper bound on payload

# F2FS inode inline flags (struct f2fs_inode.i_inline, offset 3 in node page).
# When F2FS_INLINE_DATA is set, i_addr[] stores file content, not block
# addresses — writing T5 payload there would corrupt the file.
I_INLINE_OFFSET = 3
F2FS_INLINE_DATA = 0x02


class NodePageSlack(BaseTechnique):
    """
    Hides data in the NULL_ADDR (unused) ``i_addr[]`` entries of a
    nominated inode node page.
    """

    name = "Node Page Slack"
    region = "NodePage"

    def __init__(self, image: F2FSImage, seed: int = 0, target_blkaddr: int = 0):
        super().__init__(image, seed)
        self.target_blkaddr = target_blkaddr or image.main_blkaddr

    @staticmethod
    def _is_inline_data(raw: bytes) -> bool:
        """Return True if the inode has F2FS_INLINE_DATA flag set.

        When inline_data is active, i_addr[] stores the file's content directly
        rather than block addresses.  Writing a T5 payload over those bytes
        would silently corrupt the file.  Always guard with this check.
        """
        return bool(raw[I_INLINE_OFFSET] & F2FS_INLINE_DATA)

    def _null_slots(self, raw: bytes) -> list[int]:
        """Return list of ``i_addr[]`` slot indices where value == NULL_ADDR."""
        slots = []
        for i in range(I_ADDR_COUNT):
            off = I_ADDR_OFFSET + i * 4
            val = struct.unpack_from("<I", raw, off)[0]
            if val == NULL_ADDR:
                slots.append(i)
        return slots

    def capacity(self) -> int:
        """Bytes available in NULL_ADDR ``i_addr[]`` slots on the target page.

        Returns 0 when F2FS_INLINE_DATA is set — those slots hold file content.
        """
        raw = self.image.read_block(self.target_blkaddr)
        if self._is_inline_data(raw):
            return 0
        return len(self._null_slots(raw)) * 4

    def write(self, payload: bytes) -> int:
        """Pack length-prefixed payload into null ``i_addr[]`` slots in index order."""
        raw = bytearray(self.image.read_block(self.target_blkaddr))
        if self._is_inline_data(bytes(raw)):
            raise ValueError(
                "T5 write aborted: target inode has F2FS_INLINE_DATA flag set. "
                "i_addr[] stores file content when inline_data is active; "
                "writing a T5 payload would corrupt the file. "
                "Target a non-inline-data inode instead."
            )
        slots = self._null_slots(bytes(raw))

        framed = frame_payload(payload)
        needed = len(framed)
        available = len(slots) * 4

        if needed > available:
            raise ValueError(
                f"Payload+header ({needed} B) exceeds available null slots "
                f"({available} B = {len(slots)} slots × 4 B)."
            )

        pos = 0
        for slot_idx in slots:
            if pos >= len(framed):
                break
            chunk = framed[pos : pos + 4].ljust(4, b"\x00")
            off = I_ADDR_OFFSET + slot_idx * 4
            raw[off : off + 4] = chunk
            pos += 4

        self.image.write_block(self.target_blkaddr, bytes(raw))
        return len(payload)

    def read(self) -> bytes:
        """
        Reconstruct payload by finding the first ``i_addr`` slot whose
        value is a plausible payload length, then collecting bytes from
        that slot to the end of the array.

        See the module docstring for the heuristic rationale.

        PRECONDITION: ``image.main_blkaddr`` must be > I_ADDR_MAX_BYTES (3692).
        All real F2FS images sized ≥ 8 MiB satisfy this (main_blkaddr > 9000);
        this heuristic is NOT reliable on mock/test images where main_blkaddr
        may be as low as 9.  Do not use T5 on images smaller than 8 MiB.
        """
        raw = self.image.read_block(self.target_blkaddr)
        max_cap = I_ADDR_MAX_BYTES  # 3692

        start_slot: int | None = None
        for i in range(I_ADDR_COUNT):
            off = I_ADDR_OFFSET + i * 4
            val = struct.unpack_from("<I", raw, off)[0]
            if 0 < val <= max_cap:
                start_slot = i
                break

        if start_slot is None:
            return b""

        collected = bytearray()
        for i in range(start_slot, I_ADDR_COUNT):
            off = I_ADDR_OFFSET + i * 4
            collected.extend(raw[off : off + 4])

        if len(collected) < FRAME_HEADER_LEN:
            return b""

        length = struct.unpack_from("<I", collected, 0)[0]
        if length == 0 or length > max_cap - FRAME_HEADER_LEN:
            return b""
        if len(collected) < FRAME_HEADER_LEN + length:
            return b""
        return bytes(collected[FRAME_HEADER_LEN : FRAME_HEADER_LEN + length])

    def clear(self) -> None:
        """Zero ALL ``i_addr`` slots — both null and previously-written slots."""
        raw = bytearray(self.image.read_block(self.target_blkaddr))
        for i in range(I_ADDR_COUNT):
            off = I_ADDR_OFFSET + i * 4
            raw[off : off + 4] = b"\x00\x00\x00\x00"
        self.image.write_block(self.target_blkaddr, bytes(raw))
