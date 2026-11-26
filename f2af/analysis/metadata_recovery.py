"""Checkpoint-aware inode metadata extraction for supported F2FS images.

Resolve selected NAT mappings and journal overlays, validate candidate inode
footers and read modification/access/change timestamps, names and attributes.
The selected SIT bit distinguishes allocated mappings from stale candidates.
A stale candidate is not proof of deletion. Optional extra-attribute birth time
is not decoded. This path does not recover file content or reconstruct history.
Scan limits and the tested clean-active-inode scope are described in the paper.
Related recovery literature informs the context, not a claim to reproduce its
published deleted-file recovery method or satisfy an ISO standard.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from ..parser.image import F2FSImage
from ..parser.structures import F2FS_BLKSIZE

logger = logging.getLogger(__name__)

# Node footer offsets within a 4096-byte node block (footer is last 24 bytes)
_FOOTER_OFFSET = F2FS_BLKSIZE - 24
_FOOTER_FMT = "<IIIQII"  # nid, ino, flag, cp_ver(8), next_blkaddr, padding? no
# Actual footer: nid(4) + ino(4) + flag(4) + cp_ver(8) + next_blkaddr(4) = 24 bytes
_FOOTER_FMT = "<IIIqI"

# F2FS inode field offsets (from linux/include/linux/f2fs_fs.h)
_OFF_MODE = 0
_OFF_UID = 4
_OFF_GID = 8
_OFF_LINKS = 12
_OFF_SIZE = 16  # uint64
_OFF_BLOCKS = 24  # uint64
_OFF_ATIME = 32  # uint64 (seconds)
_OFF_CTIME = 40  # uint64
_OFF_MTIME = 48  # uint64
_OFF_ATIME_NSEC = 56  # uint32
_OFF_CTIME_NSEC = 60
_OFF_MTIME_NSEC = 64
_OFF_GENERATION = 68
_OFF_DEPTH = 72
_OFF_XATTR_NID = 76
_OFF_FLAGS = 80
_OFF_PINO = 84  # uint32 — parent inode number
_OFF_NAMELEN = 88  # uint32
_OFF_NAME = 92  # bytes[255]

# Low three bits are cold/fsync/dentry flags; higher bits store node offset.
_NODE_OFFSET_SHIFT = 3

# Minimum valid inode number (root is 3 in F2FS)
_MIN_INO = 3

# File type bits in i_mode (POSIX)
_S_IFMT = 0o170000
_VALID_TYPES = {0o100000, 0o040000, 0o120000, 0o060000, 0o010000, 0o140000, 0o020000}

NULL_ADDR = 0x00000000
NULL_ADDR_ALT = 0xFFFFFFFF
NEW_ADDR = 0xFFFFFFFE


def _ts(secs: int, nsec: int) -> float:
    """Combine seconds + nanoseconds into a float POSIX timestamp."""
    return secs + nsec / 1_000_000_000


def _dt(secs: int, nsec: int) -> str:
    """Format as ISO-8601 UTC string."""
    if secs == 0:
        return "1970-01-01T00:00:00.000000000Z"
    ts = datetime.fromtimestamp(secs + nsec / 1e9, tz=timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{nsec:09d}Z"


@dataclass
class InodeRecord:
    """
    Metadata record for one recovered F2FS inode.

    All timestamps have nanosecond precision (POSIX epoch).
    Optional extra-attribute birth time is not decoded — crtime is None.

    Reference: Oh & Hwang (2025), struct f2fs_inode (linux/include/linux/f2fs_fs.h)
    """

    nid: int
    blkaddr: int
    i_mode: int
    mode_str: str  # ls-style: -rwxr-xr-x
    file_type: str  # "regular", "directory", "symlink", "block", etc.
    uid: int
    gid: int
    i_size: int  # bytes
    i_blocks: int  # 512-byte blocks
    i_links: int
    i_flags: int
    pino: int  # parent inode number
    name: str  # filename (may be empty for root / corrupt)
    namelen: int

    # Timestamps — seconds + nanoseconds
    mtime_s: int
    mtime_ns: int
    atime_s: int
    atime_ns: int
    ctime_s: int
    ctime_ns: int

    # Formatted ISO-8601
    mtime: str  # last data modification
    atime: str  # last access
    ctime: str  # last metadata change (inode change)
    crtime: str | None = None  # Optional extra-attribute birth time is not decoded

    # Recovery status
    is_deleted: bool | None = None  # None means not established by available evidence
    segment_valid: bool | None = None  # selected SIT validity bit for this block
    allocation_status: str = "unverified"  # allocated, stale_candidate, or unverified
    anomaly: str = ""  # blank or reason for suspicion

    def to_dict(self) -> dict:
        return asdict(self)

    def macb_line(self) -> str:
        """TSK/mactime body file format (|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime)"""
        atime = int(self.atime_s)
        mtime = int(self.mtime_s)
        ctime = int(self.ctime_s)
        crtime = 0
        return (
            f"0|{self.name}|{self.nid}|{self.mode_str}|{self.uid}|{self.gid}|"
            f"{self.i_size}|{atime}|{mtime}|{ctime}|{crtime}"
        )


def _mode_str(mode: int) -> str:
    """Convert i_mode integer to ls-style permission string."""
    ftype = mode & _S_IFMT
    type_char = {
        0o100000: "-",
        0o040000: "d",
        0o120000: "l",
        0o060000: "b",
        0o020000: "c",
        0o010000: "p",
        0o140000: "s",
    }.get(ftype, "?")
    perms = ""
    for shift in (6, 3, 0):
        bits = (mode >> shift) & 0o7
        perms += "r" if bits & 4 else "-"
        perms += "w" if bits & 2 else "-"
        perms += "x" if bits & 1 else "-"
    return type_char + perms


def _file_type(mode: int) -> str:
    ftype = mode & _S_IFMT
    return {
        0o100000: "regular",
        0o040000: "directory",
        0o120000: "symlink",
        0o060000: "block_device",
        0o020000: "char_device",
        0o010000: "fifo",
        0o140000: "socket",
    }.get(ftype, "unknown")


def _parse_inode_block(raw: bytes, expected_nid: int) -> InodeRecord | None:
    """
    Attempt to parse a 4096-byte block as an F2FS inode.

    Returns InodeRecord if valid, None otherwise.
    """
    if len(raw) < F2FS_BLKSIZE:
        return None

    # Read footer (last 24 bytes)
    footer_raw = raw[_FOOTER_OFFSET:]
    try:
        footer_nid, footer_ino, footer_flag, footer_cpver, footer_next = struct.unpack_from(
            _FOOTER_FMT, footer_raw
        )
    except struct.error:
        return None

    # An inode block has footer.nid == footer.ino (self-referential)
    if footer_nid != footer_ino:
        return None
    # And the footer NID should match the NAT entry NID
    if footer_nid != expected_nid:
        return None
    # Inode nodes have offset zero, independently of the low flag bits.
    if footer_flag >> _NODE_OFFSET_SHIFT:
        return None
    if footer_nid < _MIN_INO:
        return None

    # Parse inode fields
    try:
        (i_mode,) = struct.unpack_from("<H", raw, _OFF_MODE)
        (uid,) = struct.unpack_from("<I", raw, _OFF_UID)
        (gid,) = struct.unpack_from("<I", raw, _OFF_GID)
        (i_links,) = struct.unpack_from("<I", raw, _OFF_LINKS)
        (i_size,) = struct.unpack_from("<Q", raw, _OFF_SIZE)
        (i_blocks,) = struct.unpack_from("<Q", raw, _OFF_BLOCKS)
        (atime_s,) = struct.unpack_from("<Q", raw, _OFF_ATIME)
        (ctime_s,) = struct.unpack_from("<Q", raw, _OFF_CTIME)
        (mtime_s,) = struct.unpack_from("<Q", raw, _OFF_MTIME)
        (atime_ns,) = struct.unpack_from("<I", raw, _OFF_ATIME_NSEC)
        (ctime_ns,) = struct.unpack_from("<I", raw, _OFF_CTIME_NSEC)
        (mtime_ns,) = struct.unpack_from("<I", raw, _OFF_MTIME_NSEC)
        (i_flags,) = struct.unpack_from("<I", raw, _OFF_FLAGS)
        (pino,) = struct.unpack_from("<I", raw, _OFF_PINO)
        (namelen,) = struct.unpack_from("<I", raw, _OFF_NAMELEN)
    except struct.error:
        return None

    # Validate file type
    if (i_mode & _S_IFMT) not in _VALID_TYPES:
        return None

    # Cap namelen to avoid garbage
    namelen = min(namelen, 255)
    try:
        name_raw = raw[_OFF_NAME : _OFF_NAME + namelen]
        name = name_raw.decode("utf-8", errors="replace")
    except Exception:
        name = ""

    # Exploratory timestamp-order flag; benign causes and historical validity
    # require separate interpretation. The flag does not establish intent.
    anomaly = ""
    if mtime_s > 0 and ctime_s > 0 and mtime_s > ctime_s + 1:
        anomaly = f"mtime ({mtime_s}) > ctime ({ctime_s}) — timestamp-order flag; timestomping is not established"
    # Detect zero-epoch timestamps suggesting corruption or anti-forensic clearing
    elif mtime_s == 0 and i_size > 0:
        anomaly = "mtime=epoch-zero with data; benign setting, restoration or manipulation is possible"

    return InodeRecord(
        nid=footer_nid,
        blkaddr=0,  # filled in by caller
        i_mode=i_mode,
        mode_str=_mode_str(i_mode),
        file_type=_file_type(i_mode),
        uid=uid,
        gid=gid,
        i_size=i_size,
        i_blocks=i_blocks,
        i_links=i_links,
        i_flags=i_flags,
        pino=pino,
        name=name,
        namelen=namelen,
        mtime_s=mtime_s,
        mtime_ns=mtime_ns,
        mtime=_dt(mtime_s, mtime_ns),
        atime_s=atime_s,
        atime_ns=atime_ns,
        atime=_dt(atime_s, atime_ns),
        ctime_s=ctime_s,
        ctime_ns=ctime_ns,
        ctime=_dt(ctime_s, ctime_ns),
        crtime=None,
        anomaly=anomaly,
    )


def _segment_valid(img: F2FSImage, blkaddr: int) -> bool:
    """Return the selected checkpoint's allocation bit for this exact block."""
    state = img.state
    seg_no = (blkaddr - state.sb.main_blkaddr) // 512
    block_off = (blkaddr - state.sb.main_blkaddr) % 512
    if not 0 <= seg_no < state.sb.segment_count_main:
        raise ValueError("inode block lies outside the main area")
    from ..parser.layout import SIT_ENTRIES, bit_msb, sit_entry

    if seg_no in state.sit_journal:
        entry = state.sit_journal[seg_no]
    else:
        sit_index, entry_index = divmod(seg_no, SIT_ENTRIES)
        raw = state.image.block(state.sit_location(sit_index))
        entry = sit_entry(raw, entry_index * 74)
    return bool(bit_msb(entry["map"], block_off))


def recover_metadata(
    img: F2FSImage,
    max_nat_blocks: int = 128,
    include_deleted: bool = True,
) -> list[InodeRecord]:
    """
    Scan NAT and recover all inode metadata records.

    Parameters
    ----------
    img : F2FSImage
        Opened F2FS image (read-only is fine).
    max_nat_blocks : int
        Maximum NAT blocks to scan. 128 covers ~58,240 NIDs which is
        sufficient for any image up to ~3.5 GB. Increase for large images.
    include_deleted : bool
        If True, also return NAT/SIT-conflict candidates. This status does not
        establish deletion or recover deleted file contents.

    Returns
    -------
    list[InodeRecord]
        Sorted by mtime descending (most recently modified first).

    Reference
    ---------
    Oh & Hwang (2025) — metadata carving + virtual address table approach.
    """
    from ..parser.layout import NAT_ENTRIES, nat_entry

    state = img.state
    total_nat_blocks = state.sb.segment_count_nat // 2 * 512
    n_nat = min(total_nat_blocks, max_nat_blocks)

    records: list[InodeRecord] = []
    seen: set[int] = set()

    for blk_i in range(n_nat):
        nat_blk = state.image.block(state.nat_location(blk_i))
        for e_i in range(NAT_ENTRIES):
            nid = blk_i * NAT_ENTRIES + e_i
            entry = state.nat_journal.get(nid) or nat_entry(nat_blk, e_i * 9)
            baddr = entry["block"]

            if baddr in (NULL_ADDR, NEW_ADDR, NULL_ADDR_ALT):
                continue
            if not img.main_blkaddr <= baddr < (
                state.sb.main_blkaddr + state.sb.segment_count_main * 512
            ):
                continue
            if nid < _MIN_INO:
                continue
            if nid in seen:
                continue
            seen.add(nid)

            try:
                raw = img.read_block(baddr)
            except Exception:
                continue

            rec = _parse_inode_block(raw, nid)
            if rec is None:
                continue

            rec.blkaddr = baddr
            rec.segment_valid = _segment_valid(img, baddr)
            if rec.segment_valid:
                rec.is_deleted = False
                rec.allocation_status = "allocated"
            else:
                rec.is_deleted = None
                rec.allocation_status = "stale_candidate"
                rec.anomaly = (
                    (rec.anomaly + "; ") if rec.anomaly else ""
                ) + "NAT points to a SIT-invalid block; deletion is unconfirmed"

            if not include_deleted and rec.segment_valid is False:
                continue

            records.append(rec)

    # Sort by mtime descending (most recently modified first)
    records.sort(key=lambda r: (r.mtime_s, r.mtime_ns), reverse=True)
    logger.info(
        "metadata_recovery: %d inodes recovered (%d deleted) from %d NAT blocks",
        len(records),
        sum(1 for r in records if r.is_deleted is True),
        n_nat,
    )
    return records
