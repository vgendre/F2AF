"""Implemented AllocationChecks; no truth or experimental labels are read."""

from __future__ import annotations

from ..parser.layout import BLOCK, NAT_ENTRIES, SIT_ENTRIES, bit_msb, nat_entry, sit_entry


class AllocationChecks:
    def scan_tables(self):
        s = self.state
        expected_sit = s.sb.segment_count_main
        expected_nat = s.sb.segment_count_nat // 2 * 512
        self.coverage.update(nat_blocks_expected=expected_nat, sit_segments_expected=expected_sit)
        sit_blocks = (expected_sit + SIT_ENTRIES - 1) // SIT_ENTRIES
        if sit_blocks + expected_nat > self.max_metadata_blocks:
            self.issue("METADATA_LIMIT", "Metadata scan was capped by --max-metadata-blocks.", "incomplete")
        scanned_sit = 0
        for index in range(min(sit_blocks, self.max_metadata_blocks)):
            address = s.sit_location(index)
            raw = self.image.block(address)
            for j in range(min(SIT_ENTRIES, expected_sit - index * SIT_ENTRIES)):
                seg = index * SIT_ENTRIES + j
                entry = s.sit_journal.get(seg)
                if entry is None:
                    entry = sit_entry(raw, j * 74)
                    entry["source"] = self.image.span(address * BLOCK + j * 74, 74, "selected SIT")
                self.sits[seg] = entry
                count = sum(b.bit_count() for b in entry["map"])
                self.checked(
                    entry["count"] == count,
                    "SIT_POPCOUNT",
                    f"Segment {seg}: count does not match its validity bitmap.",
                    [entry["source"]],
                )
                self.checked(entry["type"] <= 5, "SIT_TYPE", f"Segment {seg}: invalid segment type.", [entry["source"]])
            scanned_sit += 1
        self.coverage["sit_segments_scanned"] = len(self.sits)
        budget = max(0, self.max_metadata_blocks - scanned_sit)
        stopped = False
        for index in range(min(expected_nat, budget)):
            address = s.nat_location(index)
            raw = self.image.block(address)
            for j in range(NAT_ENTRIES):
                nid = index * NAT_ENTRIES + j
                if nid < 3:
                    continue
                entry = s.nat_journal.get(nid)
                if entry is None:
                    entry = nat_entry(raw, j * 9)
                    entry["source"] = self.image.span(address * BLOCK + j * 9, 9, "selected NAT")
                if entry["block"] == 0:
                    continue
                if len(self.nats) >= self.max_nodes:
                    self.issue("NODE_LIMIT", "Allocated-node enumeration reached --max-nodes.", "incomplete")
                    stopped = True
                    break
                self.nats[nid] = entry
            if stopped:
                break
            self.coverage["nat_blocks_scanned"] += 1
        complete = (
            not stopped and self.coverage["nat_blocks_scanned"] == expected_nat and len(self.sits) == expected_sit
        )
        self.coverage["allocation_scan_complete"] = complete
        self.coverage["allocated_nodes_found"] = len(self.nats)
        if self.mode != "single" and complete:
            source = [s.checkpoint["source"]]
            self.checked(
                len(self.nats) == s.checkpoint["valid_nodes"],
                "CP_NAT_NODE_COUNT",
                "Allocated NAT count disagrees with checkpoint valid-node count.",
                source,
            )
            self.checked(
                sum(x["count"] for x in self.sits.values()) == s.checkpoint["valid_block_count"],
                "CP_SIT_BLOCK_COUNT",
                "SIT valid-block total disagrees with checkpoint count.",
                source,
            )
            self.checked(3 in self.nats, "ROOT_NAT", "Root inode has no current NAT entry.", source)

    def main_address(self, address):
        return (
            self.state.sb.main_blkaddr <= address < self.state.sb.main_blkaddr + self.state.sb.segment_count_main * 512
        )

    def allocated(self, address):
        if not self.main_address(address):
            return None, None
        seg, bit = divmod(address - self.state.sb.main_blkaddr, 512)
        entry = self.sits.get(seg)
        return (bit_msb(entry["map"], bit), entry["source"]) if entry else (None, None)
