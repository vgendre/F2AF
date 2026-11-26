"""Implemented NodeChecks; no truth or experimental labels are read."""

from __future__ import annotations

from ..evidence_io.image import EvidenceError
from ..parser.layout import BLOCK, u32
from ..parser.node import footer, inode


class NodeChecks:
    def scan_nodes(self):
        used = {}
        s = self.state
        for nid, entry in self.nats.items():
            address = entry["block"]
            if not self.checked(
                self.main_address(address),
                "NAT_ADDRESS",
                f"NID {nid}: NAT address outside main area.",
                [entry["source"]],
                nid,
            ):
                continue
            source = self.image.span(address * BLOCK, BLOCK, "node page")
            raw = self.image.block(address)
            ft = footer(raw)
            sources = [entry["source"], self.image.span(address * BLOCK + 4072, 24, "node footer")]
            self.coverage["nodes_examined"] += 1
            self.node_raw[nid] = raw
            if self.mode != "single":
                valid, sit_source = self.allocated(address)
                if valid is None:
                    self.issue(
                        "SIT_UNAVAILABLE", f"NID {nid}: allocation evidence unavailable.", "incomplete", sources, nid
                    )
                else:
                    self.checked(
                        valid,
                        "NAT_SIT",
                        f"NID {nid}: NAT references a block whose SIT bit is clear.",
                        sources + [sit_source],
                        nid,
                    )
                self.checked(
                    address not in used,
                    "DUPLICATE_NODE_ADDRESS",
                    f"NID {nid}: block also claimed by NID {used.get(address)}.",
                    sources,
                    nid,
                )
                used[address] = nid
                self.checked(
                    ft["nid"] == nid and ft["ino"] == entry["ino"],
                    "NAT_FOOTER",
                    f"NID {nid}: footer identity disagrees with NAT.",
                    sources,
                    nid,
                )
                seg, idx = divmod(address - s.sb.main_blkaddr, 512)
                try:
                    summary = s.summary(seg, idx)
                    self.checked(
                        summary["nid"] == nid and summary["type"] == 1,
                        "NODE_SUMMARY",
                        f"NID {nid}: node summary disagrees with NAT/footer.",
                        sources + [summary["source"]],
                        nid,
                    )
                except EvidenceError as exc:
                    self.issue("SUMMARY_UNAVAILABLE", str(exc), "incomplete", sources, nid)
            if entry["ino"] == nid:
                try:
                    rec = inode(raw, s.sb, nid)
                    rec.update(block=address, source=source, nat_source=entry["source"])
                    cs = rec["inode_checksum"]
                    if cs is not None:
                        self.checked(
                            cs["matches"], "INODE_CHECKSUM", f"NID {nid}: inode checksum mismatch.", [source], nid
                        )
                    self.records[nid] = rec
                except EvidenceError as exc:
                    severity = "incomplete" if exc.kind == "unsupported" else "contradicted"
                    self.issue("INODE_DECODE", f"NID {nid}: {exc}", severity, [source], nid)
        if self.mode != "single" and self.coverage["allocation_scan_complete"]:
            self.checked(
                len(self.records) == s.checkpoint["valid_inodes"],
                "CP_INODE_COUNT",
                "Decoded inode count disagrees with checkpoint.",
                [s.checkpoint["source"]],
            )
            for nid, entry in self.nats.items():
                self.checked(
                    entry["ino"] in self.records,
                    "NODE_OWNER",
                    f"NID {nid}: owning inode does not resolve.",
                    [entry["source"]],
                    nid,
                )
            for orphan in s.orphans:
                self.checked(
                    orphan["ino"] in self.records,
                    "ORPHAN_REFERENCE",
                    "Orphan entry does not resolve to an allocated inode.",
                    [orphan["source"]],
                    orphan["ino"],
                )

    def check_inode_references(self):
        """Interpret direct-address slots only when they actually contain pointers."""
        for nid, rec in self.records.items():
            raw = self.node_raw[nid]
            if rec["file_type"] not in ("regular", "directory", "symlink"):
                continue  # Special-device encodings are not data block addresses.
            if not rec["inline_flags"] & (2 | 4):
                for pos in range(rec["address_start"], rec["address_end"], 4):
                    address = u32(raw, pos)
                    if address in (0, 0xFFFFFFFF):
                        continue
                    source = self.image.span(rec["block"] * BLOCK + pos, 4, "inode data pointer")
                    if not self.checked(
                        self.main_address(address),
                        "INODE_DATA_ADDRESS",
                        f"NID {nid}: inode data pointer at byte {pos} is outside main area.",
                        [source],
                        nid,
                    ):
                        continue
                    if self.mode != "single":
                        valid, sit_source = self.allocated(address)
                        if valid is None:
                            self.issue(
                                "DATA_SIT_UNAVAILABLE",
                                f"NID {nid}: data allocation is outside scan coverage.",
                                "incomplete",
                                [source],
                                nid,
                            )
                        else:
                            self.checked(
                                valid,
                                "INODE_DATA_SIT",
                                f"NID {nid}: data pointer references a block with a clear SIT bit.",
                                [source, sit_source],
                                nid,
                            )
            if self.mode != "single":
                for child in rec["child_nids"] + [rec["xattr_nid"]]:
                    if not child:
                        continue
                    entry = self.nats.get(child)
                    if entry is None and not self.coverage["allocation_scan_complete"]:
                        self.issue(
                            "CHILD_NID_UNAVAILABLE",
                            f"NID {nid}: referenced node {child} is outside scan coverage.",
                            "incomplete",
                            [rec["source"]],
                            nid,
                        )
                    else:
                        self.checked(
                            entry is not None and entry["ino"] == nid,
                            "CHILD_NID_OWNER",
                            f"NID {nid}: referenced node {child} is missing or has a different owner.",
                            [rec["source"]],
                            nid,
                        )
