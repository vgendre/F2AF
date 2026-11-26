#!/usr/bin/env python3
"""Compare F2AF inode metadata extraction with the corpus native manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

from f2af.analysis.metadata_recovery import recover_metadata
from f2af.parser.image import F2FSImage

FIELD_MAP = {
    "i_mode": "mode",
    "uid": "uid",
    "gid": "gid",
    "i_links": "links",
    "i_size": "size_bytes",
    "i_blocks": "blocks_raw",
    "atime_s": "atime_s",
    "atime_ns": "atime_ns",
    "ctime_s": "ctime_s",
    "ctime_ns": "ctime_ns",
    "mtime_s": "mtime_s",
    "mtime_ns": "mtime_ns",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results/native_submission_replication_20261020_n10"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/metadata_recovery_validation_20261021.json"),
    )
    args = parser.parse_args()
    code_root = Path(__file__).resolve().parents[1]
    results_dir = args.results_dir if args.results_dir.is_absolute() else code_root / args.results_dir
    output = args.output if args.output.is_absolute() else code_root / args.output
    manifests = sorted((results_dir / "images/native_bases").glob("*/base.provenance.json"))
    if not manifests:
        parser.error(f"No baseline provenance manifests found under {results_dir}")

    totals = {
        "expected_inodes": 0,
        "recovered_expected_inodes": 0,
        "missing_inodes": 0,
        "extra_inodes": 0,
        "field_matches": 0,
        "field_comparisons": 0,
        "field_mismatches": 0,
        "allocated_inodes": 0,
        "stale_candidates": 0,
        "confirmed_deleted": 0,
    }
    images = []
    started = time.monotonic()
    for manifest_path in manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        image = manifest_path.parent / "base.img"
        expected = {
            str(record["nid"]): record["fields"]
            for record in manifest["ground_truth"]["native_fields"]
        }
        with F2FSImage(image, writable=False) as fs:
            records = recover_metadata(fs, max_nat_blocks=128, include_deleted=True)
        recovered = {str(record.nid): record for record in records}
        common = expected.keys() & recovered.keys()
        matches = 0
        comparisons = 0
        for nid in common:
            for output_field, reference_field in FIELD_MAP.items():
                comparisons += 1
                matches += getattr(recovered[nid], output_field) == expected[nid][reference_field]

        expected_ids = expected.keys()
        recovered_ids = recovered.keys()
        missing = expected_ids - recovered_ids
        extra = recovered_ids - expected_ids
        totals["expected_inodes"] += len(expected)
        totals["recovered_expected_inodes"] += len(common)
        totals["missing_inodes"] += len(missing)
        totals["extra_inodes"] += len(extra)
        totals["field_matches"] += matches
        totals["field_comparisons"] += comparisons
        totals["field_mismatches"] += comparisons - matches
        totals["allocated_inodes"] += sum(r.allocation_status == "allocated" for r in records)
        totals["stale_candidates"] += sum(r.allocation_status == "stale_candidate" for r in records)
        totals["confirmed_deleted"] += sum(r.is_deleted is True for r in records)
        images.append(
            {
                "seed": manifest["seed"],
                "path": str(image.relative_to(code_root)) if image.is_relative_to(code_root) else str(image),
                "sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
                "expected_inodes": len(expected),
                "recovered_expected_inodes": len(common),
                "missing_nids": sorted(map(int, missing)),
                "extra_nids": sorted(map(int, extra)),
                "field_matches": matches,
                "field_comparisons": comparisons,
                "field_mismatches": comparisons - matches,
            }
        )

    report = {
        "study": "read-only active-inode metadata recovery validation",
        "date": "2026-10-21",
        "image_count": len(images),
        "filesystem": "F2FS 64 MiB generated regular-file images",
        "mkfs_f2fs_version": manifest.get("mkfs_f2fs_version"),
        "source": str(results_dir.relative_to(code_root)) if results_dir.is_relative_to(code_root) else str(results_dir),
        "field_mapping": FIELD_MAP,
        "aggregate": totals,
        "inode_recovery_rate": totals["recovered_expected_inodes"] / totals["expected_inodes"],
        "field_exact_match_rate": totals["field_matches"] / totals["field_comparisons"],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "limitations": [
            "pristine active-inode baselines only",
            "native manifest comparison does not validate deleted inode recovery",
            "no file-content recovery was measured",
            "single synthetic workload and F2FS tool environment",
        ],
        "images": images,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("image_count", "aggregate", "inode_recovery_rate", "field_exact_match_rate", "elapsed_seconds")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
