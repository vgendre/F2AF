"""Allocated-inode decoding; inode names are recovery hints, not current paths."""

from __future__ import annotations

import stat
import struct
from datetime import datetime, timezone
from typing import Any

from ..evidence_io.image import EvidenceError
from .layout import crc32, u16, u32, u64

TYPES = {
    0o100000: "regular",
    0o040000: "directory",
    0o120000: "symlink",
    0o060000: "block_device",
    0o020000: "char_device",
    0o010000: "fifo",
    0o140000: "socket",
}


def timestamp(raw: bytes, secs_at: int, ns_at: int) -> dict:
    # Kernel interpretation is signed seconds; preserve integers, never floats.
    seconds = struct.unpack_from("<q", raw, secs_at)[0]
    nanoseconds = u32(raw, ns_at)
    if nanoseconds >= 1_000_000_000:
        raise EvidenceError("Timestamp nanoseconds are outside [0,1000000000).")
    try:
        iso = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{nanoseconds:09d}Z"
    except (ValueError, OverflowError, OSError):
        iso = None
    return {"seconds": seconds, "nanoseconds": nanoseconds, "iso_utc": iso}


def footer(raw: bytes) -> dict:
    if len(raw) != 4096:
        raise EvidenceError("Incomplete node page.", "truncated")
    nid, ino, flag, cp_version, next_address = struct.unpack_from("<IIIQI", raw, 4072)
    return {
        "nid": nid,
        "ino": ino,
        "flags": flag,
        "node_offset": flag >> 3,
        "checkpoint_version_raw": cp_version,
        "next_address": next_address,
    }


def inode(raw: bytes, sb, expected_nid: int) -> dict:
    ft = footer(raw)
    if ft["nid"] != expected_nid or ft["ino"] != expected_nid or ft["node_offset"] != 0:
        raise EvidenceError("Inode identity or node offset disagrees with NAT.")
    mode = u16(raw, 0)
    if stat.S_IFMT(mode) not in TYPES:
        raise EvidenceError("Unrecognised inode file type.")
    inline = raw[3]
    extra = u16(raw, 360) if inline & 0x20 else 0
    if extra and (not sb.feature & 8 or extra < 4 or extra > 36 or extra % 4):
        raise EvidenceError("Invalid or unsupported inode extra-attribute size.", "unsupported")
    if inline & 0x20 and extra == 0:
        raise EvidenceError("Extra-attribute flag with zero extra size.")
    xattr = u16(raw, 362) if sb.feature & 64 and inline & 0x20 else (50 if inline & (1 | 4) else 0)
    if xattr > 200 or extra // 4 + xattr >= 923:
        raise EvidenceError("Inline xattr size exceeds supported inode address space.")
    n = u32(raw, 88)
    if n > 255:
        raise EvidenceError("32-bit inode recovery-name length exceeds 255.")
    name = raw[92 : 92 + n]
    encrypted = bool(raw[2] & 4)
    checksum = None
    if sb.feature & 32 and extra >= 12:
        seed = crc32(bytes.fromhex(sb.uuid), 0xFFFFFFFF)
        seed = crc32(raw[4076:4080], seed)
        seed = crc32(raw[68:72], seed)
        computed = crc32(raw[:368] + b"\0" * 4 + raw[372:], seed)
        checksum = {"stored": u32(raw, 368), "computed": computed, "matches": u32(raw, 368) == computed}
    times: dict[str, Any] = {"atime": timestamp(raw, 32, 56), "ctime": timestamp(raw, 40, 60), "mtime": timestamp(raw, 48, 64)}
    times["crtime"] = timestamp(raw, 372, 380) if sb.feature & 256 and extra >= 24 else None
    return {
        "nid": expected_nid,
        "file_type": TYPES[stat.S_IFMT(mode)],
        "mode": mode,
        "mode_text": stat.filemode(mode),
        "uid": u32(raw, 4),
        "gid": u32(raw, 8),
        "links": u32(raw, 12),
        "size_bytes": u64(raw, 16),
        "blocks_raw": u64(raw, 24),
        "generation": u32(raw, 68),
        "inode_flags": u32(raw, 80),
        "parent_hint": u32(raw, 84),
        "recovery_name_hint": None if encrypted else name.decode("utf-8", "replace"),
        "recovery_name_hex": name.hex(),
        "name_length": n,
        "encrypted_name": encrypted,
        "inline_flags": inline,
        "extra_size": extra,
        "inline_xattr_words": xattr,
        "inode_checksum": checksum,
        "timestamps": times,
        "footer": ft,
        "address_start": 360 + extra,
        "address_end": 4052 - xattr * 4,
        "child_nids": list(struct.unpack_from("<5I", raw, 4052)),
        "xattr_nid": u32(raw, 76),
    }
