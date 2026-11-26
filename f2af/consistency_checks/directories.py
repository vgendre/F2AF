"""Implemented DirectoryChecks; no truth or experimental labels are read."""

from __future__ import annotations

from ..evidence_io.image import EvidenceError
from ..parser.layout import BLOCK, u16, u32
from ..parser.node import footer


class DirectoryChecks:
    def directory_data(self, rec):
        raw = self.node_raw[rec["nid"]]
        if rec["inline_flags"] & 4:
            at = rec["address_start"] + 4
            size = rec["address_end"] - at
            if size <= 0:
                raise EvidenceError("Invalid inline directory size.")
            slots = size * 8 // 153
            bitmap = (slots + 7) // 8
            reserved = size - (slots * 19 + bitmap)
            yield raw[at : at + size], rec["block"] * BLOCK + at, slots, bitmap + reserved
            return
        max_blocks = (rec["size_bytes"] + BLOCK - 1) // BLOCK
        walked = 0
        seen = set()

        def pointer_array(data, start, end, logical_start):
            nonlocal walked
            for pos in range(start, end, 4):
                logical = logical_start + (pos - start) // 4
                if logical >= max_blocks:
                    break
                address = u32(data, pos)
                if not address:
                    continue
                if address in (0xFFFFFFFF, 0xFFFFFFFE) or not self.main_address(address):
                    raise EvidenceError("Directory data pointer is not a readable main-area block.")
                if address in seen:
                    raise EvidenceError("Repeated directory data block.")
                seen.add(address)
                valid, source = self.allocated(address)
                if valid is None:
                    raise EvidenceError("Directory data allocation unavailable.", "unavailable")
                if not valid:
                    raise EvidenceError("Directory data block's SIT bit is clear.")
                if self.coverage["directory_blocks_examined"] >= self.max_directory_blocks:
                    raise EvidenceError("Directory block budget exhausted.", "limit")
                self.coverage["directory_blocks_examined"] += 1
                walked += 1
                yield self.image.block(address), address * BLOCK, 214, 30

        yield from pointer_array(raw, rec["address_start"], rec["address_end"], 0)
        logical = (rec["address_end"] - rec["address_start"]) // 4
        seen_nids = set()

        def walk(nid, depth, start):
            if not nid or start >= max_blocks:
                return
            if nid in seen_nids:
                raise EvidenceError("Repeated directory index node.")
            seen_nids.add(nid)
            entry = self.nats.get(nid)
            data = self.node_raw.get(nid)
            if entry is None or data is None:
                raise EvidenceError("Directory index node unavailable.", "unavailable")
            ft = footer(data)
            if ft["nid"] != nid or ft["ino"] != rec["nid"] or ft["node_offset"] == 0:
                raise EvidenceError("Directory index node ownership mismatch.")
            valid, _ = self.allocated(entry["block"])
            if valid is not True:
                raise EvidenceError(
                    "Directory index node is not corroborated by SIT.", "invalid" if valid is False else "unavailable"
                )
            if depth == 1:
                yield from pointer_array(data, 0, 4072, start)
            else:
                for i in range(1018):
                    yield from walk(u32(data, 4 * i), depth - 1, start + i * 1018 ** (depth - 1))

        for child, depth in zip(rec["child_nids"], (1, 1, 2, 2, 3)):
            yield from walk(child, depth, logical)
            logical += 1018**depth
        if max_blocks > logical:
            raise EvidenceError("Directory size exceeds address-tree capacity.")

    def scan_directories(self):
        for nid, rec in self.records.items():
            if rec["file_type"] != "directory":
                continue
            try:
                for raw, offset, slots, entries_at in self.directory_data(rec):
                    filenames_at = entries_at + slots * 11
                    j = 0
                    while j < slots:
                        if not (raw[j // 8] & (1 << (j % 8))):
                            j += 1
                            continue
                        pos = entries_at + j * 11
                        target = u32(raw, pos + 4)
                        length = u16(raw, pos + 8)
                        kind = raw[pos + 10]
                        needed = (length + 7) // 8
                        if not 1 <= length <= 255 or j + needed > slots or filenames_at + (j + needed) * 8 > len(raw):
                            raise EvidenceError("Invalid directory-entry length or slot range.")
                        if not all(raw[x // 8] & (1 << (x % 8)) for x in range(j, j + needed)):
                            raise EvidenceError("Directory-entry continuation slot is not allocated.")
                        name_bytes = raw[filenames_at + j * 8 : filenames_at + j * 8 + length]
                        name = None if rec["encrypted_name"] else name_bytes.decode("utf-8", "replace")
                        source = self.image.span(offset + pos, 11, "directory entry")
                        name_source = self.image.span(offset + filenames_at + j * 8, length, "directory name")
                        target_rec = self.records.get(target)
                        if target_rec is None:
                            if self.coverage["allocation_scan_complete"]:
                                self.issue(
                                    "DENTRY_TARGET",
                                    f"Directory {nid}: entry targets unavailable inode {target}.",
                                    sources=[source],
                                    nid=nid,
                                )
                            else:
                                self.issue(
                                    "DENTRY_TARGET_UNAVAILABLE",
                                    f"Directory {nid}: target {target} outside completed coverage.",
                                    "incomplete",
                                    [source],
                                    nid,
                                )
                        else:
                            expected = {
                                "regular": 1,
                                "directory": 2,
                                "char_device": 3,
                                "block_device": 4,
                                "fifo": 5,
                                "socket": 6,
                                "symlink": 7,
                            }[target_rec["file_type"]]
                            self.checked(
                                kind in (0, expected),
                                "DENTRY_TYPE",
                                f"Directory {nid}: dentry type disagrees with inode {target}.",
                                [source, target_rec["source"]],
                                nid,
                            )
                        if name == ".":
                            self.checked(
                                target == nid,
                                "DOT_IDENTITY",
                                "Dot entry points to a different directory.",
                                [source],
                                nid,
                            )
                        self.links.append(
                            {
                                "parent_nid": nid,
                                "target_nid": target,
                                "name": name,
                                "name_hex": name_bytes.hex(),
                                "name_length": length,
                                "hash_code_recorded": u32(raw, pos),
                                "file_type": kind,
                                "source": source,
                                "name_source": name_source,
                            }
                        )
                        j += needed
            except EvidenceError as exc:
                self.coverage["directories_complete"] = False
                self.issue(
                    "DIRECTORY_SCAN",
                    f"Directory {nid}: {exc}",
                    "contradicted" if exc.kind == "invalid" else "incomplete",
                    [rec["source"]],
                    nid,
                )
