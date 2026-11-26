"""NAT carrier compatibility implementation.

A packed NAT entry occupies nine bytes; 455 entries leave one byte in a
4096-byte block. A NULL block address is not evidence that a NID was never
allocated. The native CLI and E1--E4 instantiate the selected-state,
transactional implementation through techniques.selection.make_technique.
Its plan excludes reserved NIDs, NEW_ADDR and journal-overridden entries,
and records eligible inode fields and NAT tails within configured limits.

The class below retains legacy/mock behavior. Its capacity and readback
heuristics must not be treated as native-state validation. No universal
novelty, invisibility or mount/GC persistence claim follows from this code.
The archived native study records NAT recovery after completed fsck and
truncation-proxy events; mount and GC setup failed. D2 flagged the evaluated
NAT payloads, while statistical detection depended on payload form.

Payloads have a four-byte little-endian length prefix. Native payload
readback and restoration require the committed transaction sidecar.
"""

import struct
from typing import cast

from ..parser.structures import F2FS_BLKSIZE
from .base import FRAME_HEADER_LEN, BaseTechnique, frame_payload, parse_framed_payload

# NULL_ADDR sentinel values in F2FS (fs/f2fs/f2fs.h: #define NULL_ADDR 0x0U).
# Legacy/mock code also accepts NEW_ADDR (0xFFFFFFFF); native planning excludes it.
NULL_ADDR = 0x00000000
NULL_ADDR_ALT = 0xFFFFFFFF
# Kernel struct f2fs_nat_entry is __packed: {__u8 version; __le32 ino; __le32 block_addr}
# = 9 bytes per entry.  4096 / 9 = 455 entries per block (floor), 1 byte slack.
# Verified against Linux 6.19.14 include/linux/f2fs_fs.h.
NAT_ENTRY_SIZE = 9  # 1 byte version + 4 bytes ino + 4 bytes block_addr
NAT_ENTRIES_PER_BLOCK = 455  # floor(4096 / 9)
NAT_BLOCK_USED_BYTES = NAT_ENTRIES_PER_BLOCK * NAT_ENTRY_SIZE  # 4095
NAT_BLOCK_SLACK_BYTES = F2FS_BLKSIZE - NAT_BLOCK_USED_BYTES  # 1


class NATManipulation(BaseTechnique):
    """
    Conceals data in (a) the ino fields of unallocated NAT entries and
    (b) the 1-byte padding region at the end of each NAT block.
    """

    name = "NAT Manipulation"
    region = "NAT"

    # Maximum NAT blocks to scan (limits execution time for large images).
    # 64 NAT blocks cover ~29k NIDs which is enough for all test images.
    _MAX_NAT_BLOCKS = 64

    def _nat_block_count(self) -> int:
        """Number of 4096-byte blocks in the NAT area."""
        return int(
            cast(int, self.image.sb.segment_count_nat)
            * (2 ** cast(int, self.image.sb.log_blocks_per_seg))
        )

    def capacity(self) -> int:
        """Return total bytes available across null NAT entries and block slack."""
        n_blocks = min(self._nat_block_count(), self._MAX_NAT_BLOCKS)
        null_entries = 0

        for block_idx in range(n_blocks):
            blkaddr = self.image.nat_blkaddr + block_idx
            raw = self.image.read_block(blkaddr)
            for i in range(NAT_ENTRIES_PER_BLOCK):
                off = i * NAT_ENTRY_SIZE  # byte 0 of 9-byte entry = version
                _, baddr = struct.unpack_from("<II", raw, off + 1)  # ino at +1, baddr at +5
                if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                    null_entries += 1

        # Each null entry gives 4 bytes (ino field at entry_offset+1);
        # each block has 1 byte of end-of-block slack (4096 - 455×9 = 1).
        return null_entries * 4 + n_blocks * NAT_BLOCK_SLACK_BYTES

    def write(self, payload: bytes) -> int:
        """
        Embed payload using null-entry ino fields first, then block slack.

        Payload is framed with a 4-byte little-endian length prefix.
        Raises ValueError if payload is empty or exceeds available capacity.
        """
        cap = self.capacity()
        framed_len = len(payload) + FRAME_HEADER_LEN
        if framed_len > cap:
            raise ValueError(
                f"Payload ({len(payload)} B + {FRAME_HEADER_LEN} B framing = "
                f"{framed_len} B) exceeds NAT capacity ({cap} B)."
            )

        remaining = bytearray(frame_payload(payload))
        written = 0

        n_blocks = min(self._nat_block_count(), self._MAX_NAT_BLOCKS)

        for block_idx in range(n_blocks):
            if not remaining:
                break
            blkaddr = self.image.nat_blkaddr + block_idx
            raw = bytearray(self.image.read_block(blkaddr))

            # Embed into ino fields of unallocated entries.
            # Each 9-byte entry: [version(1)][ino(4)][block_addr(4)].
            # We write only the 4-byte ino field (bytes off+1 to off+4).
            for i in range(NAT_ENTRIES_PER_BLOCK):
                if not remaining:
                    break
                off = i * NAT_ENTRY_SIZE  # byte 0 = version
                _, baddr = struct.unpack_from("<II", raw, off + 1)  # ino at +1, baddr at +5
                if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                    chunk = bytes(remaining[:4]).ljust(4, b"\x00")
                    raw[off + 1 : off + 5] = chunk  # write ino field only (skip version)
                    n = min(4, len(remaining))
                    written += n
                    del remaining[:4]

            # Embed into per-block end-of-block slack (1 byte at offset 4095).
            if remaining:
                slack_off = NAT_BLOCK_USED_BYTES
                slack_space = NAT_BLOCK_SLACK_BYTES
                chunk = bytes(remaining[:slack_space])
                raw[slack_off : slack_off + len(chunk)] = chunk
                written += len(chunk)
                del remaining[:slack_space]

            self.image.write_block(blkaddr, bytes(raw))

        return written

    def read(self) -> bytes:
        """
        Reconstruct payload by reading null-entry ino fields, then slack.

        Uses the 4-byte length prefix to know when to stop collecting;
        degrades to b"" on clean images or corrupt framing
        (``parse_framed_payload`` handles both cases).
        """
        collected = bytearray()
        n_blocks = min(self._nat_block_count(), self._MAX_NAT_BLOCKS)
        cap = self.capacity()

        for block_idx in range(n_blocks):
            blkaddr = self.image.nat_blkaddr + block_idx
            raw = self.image.read_block(blkaddr)

            for i in range(NAT_ENTRIES_PER_BLOCK):
                off = i * NAT_ENTRY_SIZE  # byte 0 = version
                _, baddr = struct.unpack_from("<II", raw, off + 1)  # ino at +1, baddr at +5
                if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                    collected.extend(raw[off + 1 : off + 5])  # collect ino field only

            collected.extend(raw[NAT_BLOCK_USED_BYTES:])

            # Early-exit: as soon as we have header + payload length of bytes,
            # hand off to the shared parser. It returns b"" on any failure mode
            # (clean region, truncated, corrupt framing, length > capacity).
            if len(collected) >= FRAME_HEADER_LEN:
                length = struct.unpack_from("<I", collected, 0)[0]
                if 0 < length <= cap and len(collected) >= FRAME_HEADER_LEN + length:
                    return parse_framed_payload(bytes(collected), cap)

        return parse_framed_payload(bytes(collected), cap)

    def clear(self) -> None:
        """Zero-fill all null-entry ino fields and block slack regions."""
        n_blocks = min(self._nat_block_count(), self._MAX_NAT_BLOCKS)

        for block_idx in range(n_blocks):
            blkaddr = self.image.nat_blkaddr + block_idx
            raw = bytearray(self.image.read_block(blkaddr))

            for i in range(NAT_ENTRIES_PER_BLOCK):
                off = i * NAT_ENTRY_SIZE  # byte 0 = version
                _, baddr = struct.unpack_from("<II", raw, off + 1)
                if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                    raw[off + 1 : off + 5] = b"\x00\x00\x00\x00"  # zero ino field only

            # Zero the post-entry slack region (1 byte per block).
            raw[NAT_BLOCK_USED_BYTES:] = bytes(NAT_BLOCK_SLACK_BYTES)
            self.image.write_block(blkaddr, bytes(raw))
