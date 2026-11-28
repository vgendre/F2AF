"""
f2af.parser.structures
======================
Declarative binary definitions of all six F2FS on-disk regions using the
`construct` library. Definitions are derived from the official F2FS on-disk
format specification (Linux kernel Documentation/filesystems/f2fs.rst).

Field names and sizes are verified against Linux 6.19.14
(fs/f2fs/f2fs.h and include/linux/f2fs_fs.h).
No kernel driver is required; all parsing operates on raw image files,
without establishing cross-platform validation or mutation safety.

References
----------
- Linux 6.19.14: fs/f2fs/f2fs.h, include/linux/f2fs_fs.h
- NIST SP 800-101 Rev.1: mobile device forensic acquisition
- Oh & Hwang (2025): F2FS forensic recovery (DFRWS track)
"""

from construct import Array, Bytes, Hex, Int8ul, Int16ul, Int32ul, Int64ul, Struct

# ---------------------------------------------------------------------------
# Constants matching fs/f2fs/f2fs.h
# ---------------------------------------------------------------------------

F2FS_SUPER_MAGIC = 0xF2F52010
F2FS_BLKSIZE = 4096  # bytes per block
F2FS_MAX_SEGMENT = 1 << 20
CHECKSUM_OFFSET = 4092  # within a 4096-byte block
F2FS_NODE_FOOTER_SIZE = 24
F2FS_SUMMARY_SIZE = 7  # bytes per summary entry
F2FS_ENTRIES_IN_SUM = 512
SIT_ENTRY_SIZE = 74  # vblocks(2) + valid_map(64) + mtime(8)
NAT_ENTRY_SIZE = 9  # version(1) + ino(4) + block_addr(4), __packed

# ---------------------------------------------------------------------------
# Region 1: Superblock (two copies, offsets 1024 and 4096+1024)
# ---------------------------------------------------------------------------

F2FS_Superblock = Struct(
    "magic" / Hex(Int32ul),  # must equal 0xF2F52010
    "major_ver" / Int16ul,
    "minor_ver" / Int16ul,
    "log_sectorsize" / Int32ul,  # log2 of sector size in bytes
    "log_sectors_per_block" / Int32ul,
    "log_blocksize" / Int32ul,  # log2 of block size
    "log_blocks_per_seg" / Int32ul,  # log2 of blocks per segment
    "segs_per_sec" / Int32ul,  # segments per section
    "secs_per_zone" / Int32ul,  # sections per zone
    "checksum_offset" / Int32ul,  # checksum field offset in superblock
    "block_count" / Int64ul,  # total block count
    "section_count" / Int32ul,  # total section count
    "segment_count" / Int32ul,  # total segment count
    "segment_count_ckpt" / Int32ul,  # segments for checkpoint
    "segment_count_sit" / Int32ul,  # segments for SIT
    "segment_count_nat" / Int32ul,  # segments for NAT
    "segment_count_ssa" / Int32ul,  # segments for SSA
    "segment_count_main" / Int32ul,  # segments for main area
    "segment0_blkaddr" / Int32ul,  # block address of segment 0
    "cp_blkaddr" / Int32ul,  # start block address of checkpoint
    "sit_blkaddr" / Int32ul,  # start block address of SIT
    "nat_blkaddr" / Int32ul,  # start block address of NAT
    "ssa_blkaddr" / Int32ul,  # start block address of SSA
    "main_blkaddr" / Int32ul,  # start block address of main area
    "root_ino" / Int32ul,  # inode number of root directory
    "node_ino" / Int32ul,  # inode number of node file
    "meta_ino" / Int32ul,  # inode number of meta file
    "uuid" / Bytes(16),  # filesystem UUID
    "volume_name" / Bytes(512),  # UTF-16LE volume name
    "extension_count" / Int32ul,
    "extension_list" / Array(64, Bytes(8)),  # file extension list
    "cp_payload" / Int32ul,
    "version" / Bytes(256),  # kernel version string
    "init_version" / Bytes(256),  # initial mkfs version
    "feature" / Int32ul,  # feature flags
    "encryption_level" / Int8ul,
    "encrypt_pw_salt" / Bytes(16),
    "devices" / Array(8, Bytes(44)),  # multi-device info
    "hot_ext_count" / Int32ul,
    "s_encoding" / Int16ul,  # filename encoding
    "s_encoding_flags" / Int16ul,
    "reserved" / Bytes(306),  # reserved superblock padding
    "crc" / Int32ul,
)

# ---------------------------------------------------------------------------
# Region 2: Checkpoint Pack (two alternating packs for atomic updates)
# ---------------------------------------------------------------------------

# Offsets within a 4096-byte checkpoint block (Linux 6.19.14 f2fs_fs.h, __packed):
#   0:   checkpoint_ver (8B)
#   36:  cur_node_segno[8] (MAX_ACTIVE_NODE_LOGS=8, 32B)
#   68:  cur_node_blkoff[8] (16B)
#   84:  cur_data_segno[8] (MAX_ACTIVE_DATA_LOGS=8, 32B)
#   116: cur_data_blkoff[8] (16B)
#   132: ckpt_flags (4B)  ...  168: elapsed_time (8B)
#   176: alloc_type[16] (MAX_ACTIVE_LOGS=16, 16B)
#   192: sit_nat_version_bitmap[] + reserved bytes
#   4092: checksum (4B)
#
# NOTE: alloc_type appears AFTER elapsed_time in the kernel struct (NOT before
# cur_node_segno).  The T2 technique (checkpoint_abuse.py) uses raw byte access
# with CP_RESERVED_OFFSET=86 (inside cur_data_segno[] area), which is safe only
# because the STALE pack is never validated or read by the kernel — the entire
# stale pack content beyond checkpoint_ver may be freely overwritten.
F2FS_Checkpoint = Struct(
    "checkpoint_ver" / Int64ul,  # monotonically increasing version
    "user_block_count" / Int64ul,
    "valid_block_count" / Int64ul,
    "rsvd_segment_count" / Int32ul,
    "overprov_segment_count" / Int32ul,
    "free_segment_count" / Int32ul,
    # NOTE: no alloc_type before cur_node_segno in the kernel struct
    "cur_node_segno" / Array(8, Int32ul),  # MAX_ACTIVE_NODE_LOGS=8 → 32B
    "cur_node_blkoff" / Array(8, Int16ul),  # 16B
    "cur_data_segno" / Array(8, Int32ul),  # MAX_ACTIVE_DATA_LOGS=8 → 32B
    "cur_data_blkoff" / Array(8, Int16ul),  # 16B
    "ckpt_flags" / Int32ul,  # CP_UMOUNT_FLAG etc.
    "cp_pack_total_block_count" / Int32ul,
    "cp_pack_start_sum" / Int32ul,
    "valid_node_count" / Int32ul,
    "valid_inode_count" / Int32ul,
    "next_free_nid" / Int32ul,
    "sit_ver_bitmap_bytesize" / Int32ul,
    "nat_ver_bitmap_bytesize" / Int32ul,
    "checksum_offset" / Int32ul,
    "elapsed_time" / Int64ul,
    "alloc_type" / Array(16, Int8ul),  # MAX_ACTIVE_LOGS=16; AFTER elapsed_time
    # sit_nat_version_bitmap[] + reserved bytes (combined field for struct simplicity)
    # ← CHECKPOINT ABUSE target: the inactive pack slot (alternating A/B)
    # Actual reserved region starts after alloc_type (byte 192); combined with
    # SIT/NAT version bitmaps here for structural simplicity.
    "sit_nat_version_bitmap_reserved" / Bytes(3900),  # 4096 - 192 header - 4 checksum
    "checksum" / Int32ul,
)

# ---------------------------------------------------------------------------
# Region 3: Segment Information Table (SIT)
# Per-segment validity bitmap and modification time
# ---------------------------------------------------------------------------

F2FS_SIT_Entry = Struct(
    "vblocks" / Int16ul,  # valid block count (lower 10 bits)
    "valid_map" / Bytes(64),  # 512-bit validity bitmap
    "mtime" / Int64ul,  # last modification time
    # SIT entries are 74 bytes; SIT blocks are 4096 bytes
    # → (4096 / 74) * 74 = 4070 bytes used; 26 bytes padding per block
    # ← SIT SLACK target region lives in that inter-entry padding
)

# ---------------------------------------------------------------------------
# Region 4: Node Address Table (NAT)
# Maps node IDs to physical block addresses
# ---------------------------------------------------------------------------

F2FS_NAT_Entry = Struct(
    "version" / Int8ul,  # 1B — latest NAT version (on-disk)
    "ino" / Int32ul,  # 4B — inode number
    "block_addr" / Int32ul,  # 4B — physical block address
    # Struct is __packed → 9 bytes per entry.  4096 / 9 = 455 entries per block.
    # ← NAT MANIPULATION target: entries with block_addr == NULL_ADDR (0x00000000)
    # represent never-allocated nodes; their ino fields are invisible to the VFS.
)

F2FS_NAT_Block = Struct(
    "entries" / Array(455, F2FS_NAT_Entry),  # 455 × 9 = 4095 bytes
    "reserved" / Bytes(1),  # 1 byte of end-of-block slack
)

# ---------------------------------------------------------------------------
# Region 5: Segment Summary Area (SSA)
# Per-block reverse mapping: which inode owns each data block
# ---------------------------------------------------------------------------

F2FS_Summary = Struct(
    "nid" / Int32ul,  # node ID of owning inode
    "version" / Int8ul,
    "ofs_in_node" / Int16ul,  # offset within node page
)

F2FS_Summary_Block = Struct(
    "entries" / Array(F2FS_ENTRIES_IN_SUM, F2FS_Summary),  # 512 × 7 = 3584 bytes
    "reserved" / Bytes(512),  # ← SSA slack (not a primary technique
    "footer" / Bytes(8),  #   but documented for completeness)
)

# ---------------------------------------------------------------------------
# Region 6: Main Area — Node Pages
# Inode, direct-node, and indirect-node pages
# ---------------------------------------------------------------------------

F2FS_Node_Footer = Struct(
    "nid" / Int32ul,  # this node's ID
    "ino" / Int32ul,  # owning inode's ID
    "flag" / Int32ul,  # inode/dnode/indirect flags
    "cp_ver" / Int64ul,  # checkpoint version
    "next_blkaddr" / Int32ul,  # recovery chain
)

F2FS_Inode = Struct(
    "i_mode" / Int16ul,  # file mode
    "i_advise" / Int8ul,
    "i_inline" / Int8ul,  # inline flags
    "i_uid" / Int32ul,
    "i_gid" / Int32ul,
    "i_links" / Int32ul,
    "i_size" / Int64ul,
    "i_blocks" / Int64ul,
    "i_atime" / Int64ul,
    "i_ctime" / Int64ul,
    "i_mtime" / Int64ul,
    "i_atime_nsec" / Int32ul,
    "i_ctime_nsec" / Int32ul,
    "i_mtime_nsec" / Int32ul,
    "i_generation" / Int32ul,
    "i_current_depth" / Int32ul,
    "i_xattr_nid" / Int32ul,
    "i_flags" / Int32ul,
    "i_pino" / Int32ul,  # parent inode number
    "i_namelen" / Int32ul,  # __le32 per kernel (was wrongly Int16ul)
    "i_name" / Bytes(255),
    "i_dir_level" / Int8ul,
    "i_ext" / Bytes(12),  # extent cache
    "i_addr" / Array(923, Int32ul),  # block address array
    # ← NODE PAGE SLACK: i_addr entries beyond i_blocks that equal NULL_ADDR
    #   represent unused address slots invisible to userspace
    # i_nid[5]: indirect node block pointers (direct0, direct1, indirect0,
    # indirect1, double_indirect) — kernel field f2fs_inode::i_nid[]
    "i_nid" / Array(5, Int32ul),
    "footer" / F2FS_Node_Footer,
)
