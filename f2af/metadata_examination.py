"""Blind read-only examination. No truth manifest or scenario imports."""

from __future__ import annotations

import platform
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .consistency_checks.allocation import AllocationChecks
from .consistency_checks.directories import DirectoryChecks
from .consistency_checks.nodes import NodeChecks
from .consistency_checks.registry import plan
from .evidence_assertions.assertions import AssertionBuilder
from .evidence_io.image import EvidenceError, ImageReader
from .parser.state import resolve


class Examiner(AllocationChecks, NodeChecks, DirectoryChecks, AssertionBuilder):
    def __init__(
        self,
        image: ImageReader,
        mode: str = "full",
        max_metadata_blocks: int = 131072,
        max_nodes: int = 200000,
        max_directory_blocks: int = 100000,
    ):
        self.image = image
        self.mode = mode
        self.max_metadata_blocks = max_metadata_blocks
        self.max_nodes = max_nodes
        self.max_directory_blocks = max_directory_blocks
        self.issues = []
        self.assertions = []
        self.records = {}
        self.nats = {}
        self.sits = {}
        self.node_raw = {}
        self.links = []
        self.coverage = {
            "nat_blocks_expected": None,
            "nat_blocks_scanned": 0,
            "sit_segments_expected": None,
            "sit_segments_scanned": 0,
            "allocated_nodes_found": 0,
            "nodes_examined": 0,
            "directory_blocks_examined": 0,
            "directories_complete": True,
            "allocation_scan_complete": False,
            "scope": "selected-checkpoint allocated metadata; no deleted-node carving, content verification or roll-forward",
        }
        self.checks = Counter()
        self.state = None

    def issue(self, code, message, severity="contradicted", sources=None, nid=None):
        item = {"code": code, "severity": severity, "message": message, "sources": sources or []}
        if nid is not None:
            item["nid"] = nid
        self.issues.append(item)

    def assertion(self, key, claim, value, status, sources):
        self.assertions.append(
            {
                "assertion_id": key,
                "claim": claim,
                "value": value,
                "status": status,
                "sources": sources,
                "scope": "selected checkpoint; structural support, not proof of authentic history",
            }
        )

    def checked(self, condition, code, message, sources=None, nid=None):
        self.checks[code] += 1
        if not condition:
            self.issue(code, message, sources=sources, nid=nid)
        return condition

    def run(self):
        self.state = resolve(self.image)
        self.issues.extend({**n, "sources": []} for n in self.state.notices)
        self.scan_tables()
        self.scan_nodes()
        self.check_inode_references()
        if self.mode == "full":
            self.scan_directories()
        else:
            self.coverage["directories_complete"] = False
        self.finalize_assertions()


def examine(
    path: str | Path,
    *,
    offset: int = 0,
    mode: str = "full",
    max_metadata_blocks: int = 131072,
    max_nodes: int = 200000,
    max_directory_blocks: int = 100000,
) -> dict:
    if mode not in ("full", "single", "no-directory"):
        raise ValueError("Unknown examination mode.")
    if min(max_metadata_blocks, max_nodes, max_directory_blocks) < 1:
        raise ValueError("Resource limits must be positive.")
    started = time.monotonic()
    report = {
        "schema_version": "f2af-examination-2.0",
        "software_version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "configuration": {
            "mode": mode,
            "offset": offset,
            "max_metadata_blocks": max_metadata_blocks,
            "max_nodes": max_nodes,
            "max_directory_blocks": max_directory_blocks,
        },
        "interpretation": "Consistency and contradictions within the stated scope do not prove authentic history or malicious intent.",
        "dependency_note": "Assertions can share NAT/SIT journals, checkpoints and node pages; they are not independent observations.",
        "check_plan": plan(mode),
        "limitations": [
            "No authenticated historical event times or proof of intent.",
            "No complete fsck replacement: regular-file indirect data contents and data-summary backlinks are not fully validated.",
            "No decryption, decompression, Android acquisition, deleted-content recovery, journal replay or roll-forward.",
        ],
        "image": {"path": str(Path(path).resolve())},
        "state": None,
        "candidates": [],
        "issues": [],
        "records": [],
        "assertions": [],
        "directory_links": [],
        "coverage": {},
    }
    try:
        with ImageReader(path, offset) as img:
            before = img.digest()
            report["image"].update(size_bytes=img.size, partition_offset=offset, sha256_before=before)
            examiner = Examiner(img, mode, max_metadata_blocks, max_nodes, max_directory_blocks)
            try:
                examiner.run()
            except EvidenceError as exc:
                examiner.issue(
                    "EXAMINATION_STOPPED", str(exc), "contradicted" if exc.kind == "invalid" else "incomplete"
                )
                if hasattr(exc, "candidates"):
                    report["candidates"] = exc.candidates
            after = img.digest()
            preserved = before == after and img.stat_unchanged()
            report["image"].update(sha256_after=after, unchanged=preserved)
            if not preserved:
                examiner.issue(
                    "EVIDENCE_CHANGED", "File bytes or file identity changed during examination.", "incomplete"
                )
                for a in examiner.assertions:
                    a["status"] = "indeterminate"
                for rec in examiner.records.values():
                    rec["assessment"] = "indeterminate"
            if examiner.state:
                s = examiner.state
                report["state"] = {
                    "superblock": s.sb.fields,
                    "selected_superblock_offset": img.offset + s.sb.offset,
                    "checkpoint": s.checkpoint,
                    "nat_journal_entries": len(s.nat_journal),
                    "sit_journal_entries": len(s.sit_journal),
                    "orphans": s.orphans,
                }
                report["candidates"] = s.candidates
            report.update(
                issues=examiner.issues,
                records=list(examiner.records.values()),
                assertions=examiner.assertions,
                directory_links=examiner.links,
                coverage=examiner.coverage,
                checks_executed=dict(examiner.checks),
            )
            report["io"] = {
                "read_operations": img.read_operations,
                "bytes_read_including_repeats": img.read_bytes_total,
            }
    except (EvidenceError, OSError) as exc:
        report["issues"].append(
            {"code": "INPUT_UNAVAILABLE", "severity": "incomplete", "message": str(exc), "sources": []}
        )
    if not report["image"].get("unchanged", False):
        report["status"] = "indeterminate"
    elif any(i["severity"] == "contradicted" for i in report["issues"]):
        report["status"] = "inconsistent"
    elif not report["coverage"].get("allocation_scan_complete") or any(
        i["severity"] == "incomplete" for i in report["issues"]
    ):
        report["status"] = "indeterminate"
    else:
        report["status"] = "consistent_within_scope"
    report["assertion_counts"] = dict(Counter(a["status"] for a in report["assertions"]))
    report["elapsed_seconds"] = round(time.monotonic() - started, 6)
    return report
