"""Implemented AssertionBuilder; no truth or experimental labels are read."""

from __future__ import annotations

from ..evidence_io.image import EvidenceError
from ..parser.layout import BLOCK


class AssertionBuilder:
    def finalize_assertions(self):
        incomplete_global = any(x["severity"] == "incomplete" and "nid" not in x for x in self.issues)
        inconsistent_global = any(x["severity"] == "contradicted" and "nid" not in x for x in self.issues)
        for nid, rec in self.records.items():
            associated = [x for x in self.issues if x.get("nid") == nid]
            contradicted = inconsistent_global or any(x["severity"] == "contradicted" for x in associated)
            incomplete = incomplete_global or any(x["severity"] == "incomplete" for x in associated)
            status = (
                "contradicted"
                if contradicted
                else "indeterminate"
                if incomplete or not self.coverage["allocation_scan_complete"] or self.mode == "single"
                else "supported"
            )
            rec["assessment"] = status
            allocation_sources = [rec["nat_source"], rec["source"], self.state.checkpoint["source"]]
            _, sit_source = self.allocated(rec["block"])
            if sit_source:
                allocation_sources.append(sit_source)
            if self.mode != "single":
                segment, index = divmod(rec["block"] - self.state.sb.main_blkaddr, 512)
                try:
                    allocation_sources.append(self.state.summary(segment, index)["source"])
                except EvidenceError:
                    pass
            self.assertion(
                f"inode:{nid}:allocation",
                "NAT reference identifies a structurally compatible allocated inode",
                rec["block"],
                status,
                allocation_sources,
            )
            for name, sec_at, ns_at in (("atime", 32, 56), ("ctime", 40, 60), ("mtime", 48, 64), ("crtime", 372, 380)):
                val = rec["timestamps"][name]
                if val is not None:
                    self.assertion(
                        f"inode:{nid}:recorded_{name}",
                        f"Recorded {name}; not independently authenticated event time",
                        val,
                        status,
                        [
                            self.image.span(rec["block"] * BLOCK + sec_at, 8, "inode timestamp seconds"),
                            self.image.span(rec["block"] * BLOCK + ns_at, 4, "inode timestamp nanoseconds"),
                        ],
                    )
                    self.assertions[-1]["depends_on"] = [f"inode:{nid}:allocation"]
        for link in self.links:
            parent = self.records.get(link["parent_nid"])
            target = self.records.get(link["target_nid"])
            states = {x["assessment"] for x in (parent, target) if x}
            status = (
                "contradicted"
                if "contradicted" in states
                else "supported"
                if states == {"supported"} and parent and target
                else "indeterminate"
            )
            self.assertion(
                f"dentry:{link['source']['offset']}",
                "Recorded directory entry links name bytes to inode",
                {k: link[k] for k in ("parent_nid", "target_nid", "name_hex")},
                status,
                [link["source"], link["name_source"]],
            )
            self.assertions[-1]["depends_on"] = [
                f"inode:{link['parent_nid']}:allocation",
                f"inode:{link['target_nid']}:allocation",
            ]
