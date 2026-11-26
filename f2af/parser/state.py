"""Resolve one checkpoint state; preserve copies and physical provenance."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..evidence_io.image import EvidenceError, ImageReader
from .layout import (
    BLOCK,
    FEATURE_NAMES,
    NAT_ENTRIES,
    Superblock,
    bit_msb,
    checkpoint_header,
    nat_entry,
    newer,
    parse_superblock,
    sit_entry,
    u16,
    u32,
)


@dataclass
class State:
    image: ImageReader
    sb: Superblock
    checkpoint: dict
    candidates: list[dict]
    notices: list[dict]
    nat_bitmap: bytes = b""
    sit_bitmap: bytes = b""
    nat_journal: dict = field(default_factory=dict)
    sit_journal: dict = field(default_factory=dict)
    summaries: dict = field(default_factory=dict)
    orphans: list[dict] = field(default_factory=list)

    def nat_location(self, index: int) -> int:
        count = self.sb.segment_count_nat // 2 * 512
        if not 0 <= index < count:
            raise EvidenceError("NAT logical block index out of range.")
        return self.sb.nat_blkaddr + (index // 512) * 1024 + index % 512 + 512 * bit_msb(self.nat_bitmap, index)

    def sit_location(self, index: int) -> int:
        count = self.sb.segment_count_sit // 2 * 512
        if not 0 <= index < count:
            raise EvidenceError("SIT logical block index out of range.")
        return self.sb.sit_blkaddr + index + count * bit_msb(self.sit_bitmap, index)

    def summary(self, segment: int, index: int) -> dict:
        if not 0 <= segment < self.sb.segment_count_main or not 0 <= index < 512:
            raise EvidenceError("Summary coordinate out of range.")
        if segment in self.summaries:
            entries = self.summaries[segment]
            if index not in entries:
                raise EvidenceError("Current-segment summary entry unavailable at this checkpoint.", "unavailable")
            return entries[index]
        address = self.sb.ssa_blkaddr + segment
        if address >= self.sb.main_blkaddr:
            raise EvidenceError("SSA mapping exceeds SSA area.")
        raw = self.image.block(address)
        at = index * 7
        return {
            "nid": u32(raw, at),
            "version": raw[at + 4],
            "ofs": u16(raw, at + 5),
            "type": raw[4091],
            "source": self.image.span(address * BLOCK + at, 7, "SSA"),
        }


def validate_geometry(sb: Superblock, image: ImageReader) -> None:
    if sb.log_blocksize != 12 or sb.log_blocks_per_seg != 9:
        raise EvidenceError("This release supports 4096-byte blocks and 512-block segments.", "unsupported")
    if sb.major != 1 or not 9 <= sb.log_sectorsize <= 12 or sb.log_sectorsize + sb.log_sectors_per_block != 12:
        raise EvidenceError("Unsupported format version or inconsistent sector geometry.", "unsupported")
    if sb.segs_per_sec < 1 or sb.secs_per_zone < 1 or sb.segment_count_main < 1:
        raise EvidenceError("Invalid section/segment geometry.")
    if sb.segment_count_sit < 2 or sb.segment_count_sit % 2 or sb.segment_count_nat < 2 or sb.segment_count_nat % 2:
        raise EvidenceError("NAT/SIT areas require two equal copies.")
    if sb.segment_count_ckpt != 2 or sb.cp_blkaddr != sb.segment0_blkaddr or sb.cp_blkaddr < 2:
        raise EvidenceError("Invalid checkpoint geometry.")
    areas = [
        ("cp_blkaddr", "segment_count_ckpt", "sit_blkaddr"),
        ("sit_blkaddr", "segment_count_sit", "nat_blkaddr"),
        ("nat_blkaddr", "segment_count_nat", "ssa_blkaddr"),
        ("ssa_blkaddr", "segment_count_ssa", "main_blkaddr"),
    ]
    for start, count, end in areas:
        if getattr(sb, start) + getattr(sb, count) * 512 != getattr(sb, end):
            raise EvidenceError(f"Inconsistent area boundary: {start} to {end}.")
    if sb.main_blkaddr + sb.segment_count_main * 512 > sb.block_count:
        raise EvidenceError("Main area exceeds declared volume size.")
    if sb.block_count * BLOCK > image.available:
        raise EvidenceError("Acquired image is shorter than the declared filesystem.", "truncated")
    if sb.cp_payload > 508:
        raise EvidenceError("Checkpoint payload exceeds pack capacity.")
    if sb.feature & ~sum(FEATURE_NAMES):
        raise EvidenceError(f"Unknown feature bits: 0x{sb.feature & ~sum(FEATURE_NAMES):x}.", "unsupported")
    if sb.feature & (2 | 8192 | 16384):
        raise EvidenceError(
            "Zoned, compression and read-only-layout feature variants are not supported in this release.", "unsupported"
        )
    if any(d["path"] or d["segments"] for d in sb.devices[1:]):
        raise EvidenceError("Multi-device images require device mapping not implemented here.", "unsupported")
    if (sb.root_ino, sb.node_ino, sb.meta_ino) != (3, 1, 2):
        raise EvidenceError("Unexpected reserved inode identities.")


def resolve(image: ImageReader) -> State:
    candidates = []
    valid = []
    notices = []
    failures = []
    for offset in (1024, 5120):
        try:
            sb = parse_superblock(image.read(offset, 3072), offset)
            validate_geometry(sb, image)
            valid.append(sb)
            candidates.append(
                {"kind": "superblock", "offset": image.offset + offset, "valid": True, "fields": sb.fields}
            )
        except EvidenceError as exc:
            failures.append(exc)
            candidates.append(
                {
                    "kind": "superblock",
                    "offset": image.offset + offset,
                    "valid": False,
                    "reason": str(exc),
                    "failure_kind": exc.kind,
                }
            )
    if not valid:
        err = EvidenceError(
            "No usable superblock. " + " | ".join(str(e) for e in failures), failures[0].kind if failures else "invalid"
        )
        err.candidates = candidates
        raise err
    sb = valid[0]
    if len(valid) == 2 and valid[0].raw != valid[1].raw:
        err = EvidenceError("Both superblocks are readable but differ; state selection is ambiguous.", "ambiguous")
        err.candidates = candidates
        raise err
    if len(valid) == 1:
        notices.append(
            {
                "code": "SUPERBLOCK_FALLBACK",
                "message": "Only one usable superblock; candidate failures are preserved.",
                "severity": "incomplete",
            }
        )
    packs = []
    for pack in range(2):
        address = sb.cp_blkaddr + pack * 512
        try:
            raw = image.block(address)
            cp = checkpoint_header(raw)
            if not 2 < cp["total_blocks"] <= 512:
                raise EvidenceError("Checkpoint pack length outside (2,512].")
            tail = checkpoint_header(image.block(address + cp["total_blocks"] - 1))
            if tail["version"] != cp["version"]:
                raise EvidenceError("Checkpoint first/last versions disagree.")
            if not 1 + sb.cp_payload <= cp["start_sum"] < cp["total_blocks"] - 1:
                raise EvidenceError("Checkpoint summary boundary is invalid.")
            if (
                cp["valid_inodes"] > cp["valid_nodes"]
                or cp["valid_nodes"] > cp["valid_block_count"]
                or cp["valid_block_count"] > sb.segment_count_main * 512
            ):
                raise EvidenceError("Checkpoint counts are inconsistent.")
            if any(n >= sb.segment_count_main for n in cp["node_segments"] + cp["data_segments"]):
                raise EvidenceError("Current segment outside main area.")
            if any(n > 512 for n in cp["node_offsets"] + cp["data_offsets"]) or any(
                x not in (0, 1) for x in cp["alloc_type"]
            ):
                raise EvidenceError("Invalid current-segment offset/allocation type.")
            if len(set(cp["node_segments"] + cp["data_segments"])) != 6:
                raise EvidenceError(
                    "Duplicate current segments; unsupported or invalid active-log layout.", "unsupported"
                )
            expected_nat = sb.segment_count_nat // 2 * 512 // 8
            expected_sit = sb.segment_count_sit // 2 * 512 // 8
            if (cp["nat_bitmap_bytes"], cp["sit_bitmap_bytes"]) != (expected_nat, expected_sit):
                raise EvidenceError("Checkpoint version-bitmap lengths disagree with geometry.")
            cp.update({"pack": pack, "address": address, "source": image.span(address * BLOCK, 192, "checkpoint")})
            packs.append(cp)
            candidates.append({"kind": "checkpoint", "pack": pack, "valid": True, **cp})
        except EvidenceError as exc:
            candidates.append(
                {
                    "kind": "checkpoint",
                    "pack": pack,
                    "address": address,
                    "valid": False,
                    "reason": str(exc),
                    "failure_kind": exc.kind,
                }
            )
    if not packs:
        err = EvidenceError("Neither checkpoint pack passed validation.")
        err.candidates = candidates
        raise err
    cp = packs[0]
    if len(packs) == 2:
        delta = (packs[0]["version"] - packs[1]["version"]) & ((1 << 64) - 1)
        if delta == (1 << 63):
            raise EvidenceError("Checkpoint versions differ by half a counter cycle.", "ambiguous")
        if delta == 0 and image.block(packs[0]["address"]) != image.block(packs[1]["address"]):
            notices.append(
                {
                    "code": "CHECKPOINT_VERSION_TIE",
                    "message": "Equal checkpoint versions with different headers: selected pack 0, matching Linux v6.12 f2fs_get_valid_checkpoint. Both candidates are retained.",
                    "severity": "information",
                }
            )
        if newer(packs[1]["version"], cp["version"]):
            cp = packs[1]
    else:
        notices.append(
            {
                "code": "CHECKPOINT_FALLBACK",
                "message": "Only one valid checkpoint pack; this can occur after interrupted updates and does not establish tampering.",
                "severity": "incomplete",
            }
        )
    if not cp["flags"] & 1:
        notices.append(
            {
                "code": "UNCLEAN_CHECKPOINT",
                "message": "Checkpoint snapshot only: post-checkpoint roll-forward recovery is not implemented.",
                "severity": "incomplete",
            }
        )
    if cp["flags"] & (8 | 16 | 0x800 | 0x1000 | 0x2000 | 0x4000):
        notices.append(
            {
                "code": "CHECKPOINT_CONDITION",
                "message": "Checkpoint contains error, recovery, disabled-checkpoint or resize flags.",
                "severity": "incomplete",
            }
        )
    if cp["flags"] & ~0x7FFF:
        raise EvidenceError("Unknown checkpoint flags.", "unsupported")
    state = State(image, sb, cp, candidates, notices)
    try:
        _bitmaps(state)
        _summaries_and_journals(state)
        _orphans(state)
    except EvidenceError as exc:
        exc.candidates = candidates
        raise
    return state


def _bitmaps(state: State) -> None:
    cp, sb, img = state.checkpoint, state.sb, state.image
    raw = img.read(cp["address"] * BLOCK, (1 + sb.cp_payload) * BLOCK)
    ns, ss = cp["nat_bitmap_bytes"], cp["sit_bitmap_bytes"]
    if cp["flags"] & 0x400:
        if cp["checksum_offset"] != 192:
            raise EvidenceError("Large-NAT bitmap checkpoint has unexpected checksum offset.")
        nat_at, sit_at = 196, 196 + ns
    elif sb.cp_payload:
        nat_at, sit_at = 192, BLOCK
    else:
        sit_at, nat_at = 192, 192 + ss
    for at, size, label in ((nat_at, ns, "NAT"), (sit_at, ss, "SIT")):
        if at + size > len(raw) or (at <= cp["checksum_offset"] < at + size):
            raise EvidenceError(f"{label} bitmap exceeds checkpoint payload or overlaps checksum.")
    state.nat_bitmap = raw[nat_at : nat_at + ns]
    state.sit_bitmap = raw[sit_at : sit_at + ss]


def _journal(state: State, raw: bytes, offset: int, kind: str) -> dict:
    count = u16(raw, 0)
    stride, maximum = (13, 38) if kind == "NAT" else (78, 6)
    if count > maximum:
        raise EvidenceError(f"{kind} journal count {count} exceeds {maximum}.", offset=offset)
    result = {}
    for i in range(count):
        at = 2 + i * stride
        key = u32(raw, at)
        limit = state.sb.segment_count_nat // 2 * 512 * NAT_ENTRIES if kind == "NAT" else state.sb.segment_count_main
        if key >= limit or key in result:
            raise EvidenceError(f"Duplicate or out-of-range {kind} journal key.", offset=offset + at)
        item = nat_entry(raw, at + 4) if kind == "NAT" else sit_entry(raw, at + 4)
        item["source"] = state.image.span(offset + at + 4, stride - 4, kind + " journal")
        result[key] = item
    return result


def _summaries_and_journals(state: State) -> None:
    cp, img = state.checkpoint, state.image
    start = cp["address"] + cp["start_sum"]
    has_nodes = bool(cp["flags"] & (1 | 32))
    node_start = cp["address"] + cp["total_blocks"] - 4 if has_nodes else None
    data_end = node_start if has_nodes else cp["address"] + cp["total_blocks"] - 1
    if cp["flags"] & 4:
        if start >= data_end:
            raise EvidenceError("Missing compact summary block.")
        raw = img.block(start)
        state.nat_journal = _journal(state, raw[:507], start * BLOCK, "NAT")
        state.sit_journal = _journal(state, raw[507:1014], start * BLOCK + 507, "SIT")
        address, pos = start, 1014
        for i, segment in enumerate(cp["data_segments"]):
            entries = {}
            count = 512 if cp["alloc_type"][i] == 1 else cp["data_offsets"][i]
            for j in range(count):
                if pos + 7 > 4091:
                    address += 1
                    if address >= data_end:
                        raise EvidenceError("Compact summary entries exceed checkpoint summary area.")
                    raw = img.block(address)
                    pos = 0
                entries[j] = {
                    "nid": u32(raw, pos),
                    "version": raw[pos + 4],
                    "ofs": u16(raw, pos + 5),
                    "type": 0,
                    "source": img.span(address * BLOCK + pos, 7, "compact summary"),
                }
                pos += 7
            state.summaries[segment] = entries
    else:
        if data_end - start != 3:
            raise EvidenceError("Unexpected normal data-summary layout.", "unsupported")
        for i, segment in enumerate(cp["data_segments"]):
            address = start + i
            raw = img.block(address)
            state.summaries[segment] = _summary_entries(state, raw, address, 0)
            if i == 0:
                state.nat_journal = _journal(state, raw[3584:4091], address * BLOCK + 3584, "NAT")
            if i == 2:
                state.sit_journal = _journal(state, raw[3584:4091], address * BLOCK + 3584, "SIT")
    if has_nodes:
        if node_start is None or node_start < start:
            raise EvidenceError("Missing node summaries.")
        for i, segment in enumerate(cp["node_segments"]):
            address = node_start + i
            state.summaries[segment] = _summary_entries(state, img.block(address), address, 1)
    else:
        for segment in cp["node_segments"]:
            state.summaries[segment] = {}  # Requires recovery; never substitute stale SSA.


def _summary_entries(state: State, raw: bytes, address: int, expected: int) -> dict:
    if raw[4091] != expected:
        raise EvidenceError("Current summary footer has the wrong entry type.", offset=address * BLOCK + 4091)
    return {
        i: {
            "nid": u32(raw, i * 7),
            "version": raw[i * 7 + 4],
            "ofs": u16(raw, i * 7 + 5),
            "type": expected,
            "source": state.image.span(address * BLOCK + i * 7, 7, "checkpoint summary"),
        }
        for i in range(512)
    }


def _orphans(state: State) -> None:
    cp, sb, img = state.checkpoint, state.sb, state.image
    count = cp["start_sum"] - 1 - sb.cp_payload
    present = bool(cp["flags"] & 2)
    if present != (count > 0):
        raise EvidenceError("Orphan flag and checkpoint orphan area disagree.")
    seen = set()
    for i in range(count):
        address = cp["address"] + 1 + sb.cp_payload + i
        raw = img.block(address)
        n = u32(raw, 4088)
        if not 1 <= n <= 1020 or u16(raw, 4084) != i + 1 or u16(raw, 4086) != count:
            raise EvidenceError("Invalid orphan count or block numbering.", offset=address * BLOCK + 4084)
        for j in range(n):
            ino = u32(raw, j * 4)
            if ino < 3 or ino in seen:
                raise EvidenceError("Duplicate or reserved orphan inode.")
            seen.add(ino)
            state.orphans.append({"ino": ino, "source": img.span(address * BLOCK + j * 4, 4, "orphan inode")})
