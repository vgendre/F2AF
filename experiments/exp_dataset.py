"""
experiments.exp_dataset
========================
Dataset Generation Pipeline

Generates the labelled dataset used by the Phase 2 benchmark and ML experiments.

Dataset design
--------------
  N_CLEAN    = 90 clean F2FS images (30 per size: 64, 256, 1024 MiB)
  N_TAMPERED = N_CLEAN x 6 techniques x 5 payload types = 2,700 attempts
  TOTAL      = 2,790 manifest records before capacity/population skips

The six evaluated techniques are T1--T6 (NAT Manipulation, Checkpoint Abuse,
SIT Slack, Orphan Inode Misuse, Node Page Slack, Segment Hiding).
These are the only techniques included in ALL_TECHNIQUES and the E1--E4 benchmark.

Labelling
---------
  label=0  clean image (no payload)
  label=1  tampered (technique applied)

  Metadata per sample:
    image_path, technique, payload_type, label, sha256_clean, sha256_tampered,
    capacity_bytes, payload_size_bytes, write_success, seed

Image population (Linux only, requires mount)
----------------------------------------------
On Linux with root, each clean image is populated with realistic file-system
activity before technique injection:
    mkdir /f2af_test/{docs,logs,media}
    write 5 small text files in /docs
    write 2 binary files in /media
    delete 2 files (creates recoverable deleted inodes)
    sync

On Windows / non-Linux, population is skipped (clean image remains as-is).
Only T1--T6 are included in the benchmark design.

Outputs
-------
  data/dataset/dataset_manifest.json   — full six-technique (T1–T6) manifest
  data/dataset/clean/                  — clean image copies (auto-deleted unless kept)
  data/dataset/tampered/               — tampered image copies (auto-deleted unless kept)
  results/reproduction_n10/dataset_generation_report.json

Run
---
    # Memory-safe full run (images auto-deleted after hashing; only manifest kept):
    python -m experiments.exp_dataset --real --batched
    # Keep images / restrict tiers:
    python -m experiments.exp_dataset --real --batched --keep-images --sizes 64
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from f2af import __version__ as F2AF_VERSION
from f2af.benchmark.scenarios import (
    BENCHMARK_SCHEMA_VERSION,
    SCENARIOS,
    build_benchmark_record,
    expected_detector_scope,
    label_regions_for,
    scenario_design_summary,
)
from f2af.crypto.engine import encrypt
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES

from .config import ExperimentConfig
from .image_factory import MockImageFactory, RealImageFactory

logger = logging.getLogger(__name__)

DATASET_DIR = Path("data/dataset")
DATASET_SCHEMA_VERSION = "2.0"
POPULATION_DEPENDENT_TECHNIQUES: set[str] = set()  # no population-dependent techniques
PAYLOAD_TYPES = [
    ("raw_32b",        None,         32),          # 32-byte raw marker
    ("raw_512b",       None,         512),          # 512-byte raw
    ("aes256gcm_32b",  "f2af_pw",    32),           # 32-byte AES-256-GCM
    ("aes256gcm_512b", "f2af_pw",    512),          # 512-byte AES-256-GCM
    ("sparse_512b",    None,         512),          # sparse low-entropy payload
]

# File-system activity script (Linux/mount only)
FS_ACTIVITY_SCRIPT = """
set -e
ROOT="{mnt}"
mkdir -p "$ROOT/case_docs" "$ROOT/logs" "$ROOT/media"
echo "Case report 001" > "$ROOT/case_docs/report_001.txt"
echo "Audit log entry" > "$ROOT/logs/audit.log"
dd if=/dev/urandom bs=512 count=4 of="$ROOT/media/evidence.bin" 2>/dev/null
echo "Case notes alpha" > "$ROOT/case_docs/notes_alpha.txt"
echo "System event 001" > "$ROOT/logs/sys_001.log"
echo "Case notes beta"  > "$ROOT/case_docs/notes_beta.txt"
rm "$ROOT/case_docs/notes_beta.txt"
rm "$ROOT/logs/sys_001.log"
sync
"""


# ---------------------------------------------------------------------------
# Record types
# ---------------------------------------------------------------------------

@dataclass
class DatasetRecord:
    record_id: int
    split: str                # "clean" | "tampered"
    label: int                # 0=clean, 1=tampered
    technique: str | None
    payload_type: str | None
    payload_size_bytes: int
    image_size_mb: int
    image_index: int
    seed: int
    sha256_clean: str
    sha256_tampered: str | None
    capacity_bytes: int
    write_success: bool
    fidelity: float           # byte recovery rate 0–1
    image_path: str           # relative path in dataset dir
    populated: bool           # True if FS activity was performed (Linux)
    requires_population: bool = False
    population_available: bool = False
    skip_reason: str | None = None
    scenario_type: str = "type3_multi_scenario"
    scenario_id: str = "S0_clean_baseline"
    scenario_name: str = "clean_baseline"
    workload: str = "clean"
    label_image: int = 0
    label_regions: dict[str, int] = field(default_factory=lambda: label_regions_for([]))
    techniques: list[str] = field(default_factory=list)
    payload: dict = field(default_factory=dict)
    locations: list[dict] = field(default_factory=list)
    expected_detector_scope: dict[str, list[str]] = field(
        default_factory=lambda: expected_detector_scope([])
    )
    workload_ground_truth: dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _build_payload(payload_type: str, passphrase: str | None, size: int) -> bytes:
    # Deterministic payload of exactly `size` bytes
    import hashlib as _hl
    if "sparse" in payload_type or "low_entropy" in payload_type:
        raw_sparse = bytearray(size)
        h_sparse = _hl.sha256(f"{payload_type}:{size}:sparse".encode()).digest()
        stride = max(16, size // 16)
        for i, pos in enumerate(range(0, size, stride)):
            raw_sparse[pos] = h_sparse[i % len(h_sparse)] or 1
        return bytes(raw_sparse)

    seed_bytes = f"{payload_type}:{size}".encode()
    raw = b""
    h = _hl.sha256(seed_bytes)
    while len(raw) < size:
        raw += h.digest()
        h = _hl.sha256(h.digest())
    raw = raw[:size]
    if passphrase is not None:
        return encrypt(raw, passphrase)
    return raw


def _byte_recovery_rate(recovered: bytes, probe: bytes) -> float:
    if not recovered or not probe:
        return 0.0
    n = min(len(recovered), len(probe))
    matches = sum(a == b for a, b in zip(recovered[:n], probe[:n]))
    return round(matches / len(probe), 4)


def _populate_image_linux(img_path: Path, mnt_dir: Path) -> bool:
    """
    Mount img_path, run FS activity script, unmount.
    Requires Linux + root + f2fs kernel module.
    """
    if platform.system() != "Linux":
        return False
    if os.geteuid() != 0:
        return False
    if not shutil.which("mount"):
        return False
    mnt_dir.mkdir(parents=True, exist_ok=True)
    try:
        # Set up loop device
        r = subprocess.run(
            ["losetup", "-f", "--show", str(img_path)],
            capture_output=True, text=True, check=True, timeout=10
        )
        loop = r.stdout.strip()
        try:
            subprocess.run(
                ["mount", "-t", "f2fs", loop, str(mnt_dir)],
                check=True, capture_output=True, timeout=10
            )
            script = FS_ACTIVITY_SCRIPT.format(mnt=str(mnt_dir))
            subprocess.run(
                ["bash", "-c", script],
                check=True, capture_output=True, timeout=30
            )
            subprocess.run(
                ["umount", str(mnt_dir)],
                check=True, capture_output=True, timeout=10
            )
        finally:
            subprocess.run(["losetup", "-d", loop], capture_output=True, timeout=5)
        return True
    except Exception as e:
        logger.warning("FS population failed: %s", e)
        return False


# ---------------------------------------------------------------------------
# Dataset design helpers
# ---------------------------------------------------------------------------


def technique_names() -> list[str]:
    """Return the canonical technique class names, T1--T6."""
    return [t.__name__ for t in ALL_TECHNIQUES]


def dataset_design_summary(config: ExperimentConfig, n_per_size: int | None = None) -> dict:
    """Return expected Phase 2 benchmark dimensions for manifest auditing."""
    n_each = config.n_images_per_size if n_per_size is None else n_per_size
    n_clean = len(config.image_sizes_mb) * n_each
    n_techniques = len(ALL_TECHNIQUES)
    n_payload_types = len(PAYLOAD_TYPES)
    return {
        "schema_version": DATASET_SCHEMA_VERSION,
        "phase": "phase2_tifs_benchmark",
        "technique_count": n_techniques,
        "techniques": technique_names(),
        "population_dependent_techniques": sorted(POPULATION_DEPENDENT_TECHNIQUES),
        "payload_type_count": n_payload_types,
        "payload_types": [p[0] for p in PAYLOAD_TYPES],
        "image_size_count": len(config.image_sizes_mb),
        "image_sizes_mb": list(config.image_sizes_mb),
        "n_clean_expected": n_clean,
        "n_tampered_attempts_expected": n_clean * n_techniques * n_payload_types,
        "n_records_expected": n_clean + n_clean * n_techniques * n_payload_types,
    }


def _scenario_id_for_record(record: DatasetRecord) -> str:
    """Map legacy dataset records onto the F2AF-Bench scenario catalog."""
    if record.label == 0:
        return "S1_benign_heavy_workload" if record.populated else "S0_clean_baseline"
    payload_type = record.payload_type or ""
    if "raw_32b" in payload_type:
        return "S2_single_technique_tamper"
    if "sparse" in payload_type or "low_entropy" in payload_type:
        return "S4_sparse_evasion_case"
    if "aes256gcm" in payload_type:
        return "S3_encrypted_payload_case"
    if record.populated:
        return "S5_realistic_workload_tamper"
    return "S2_single_technique_tamper"


def _enrich_benchmark_record(record: DatasetRecord) -> DatasetRecord:
    """Populate F2AF-Bench scenario and ground-truth fields in-place."""
    techniques = [record.technique] if record.technique else []
    bench = build_benchmark_record(
        record_id=record.record_id,
        scenario_id=_scenario_id_for_record(record),
        techniques=techniques,
        payload_type=record.payload_type,
        payload_size_bytes=record.payload_size_bytes,
        fill_ratio=None,
        image_size_mb=record.image_size_mb,
        seed=record.seed,
        sha256_clean=record.sha256_clean,
        sha256_tampered=record.sha256_tampered,
        capacity_bytes=record.capacity_bytes,
        write_success=record.write_success,
        generator_version=F2AF_VERSION,
        skip_reason=record.skip_reason,
    )
    record.scenario_type = bench["scenario_type"]
    record.scenario_id = bench["scenario_id"]
    record.scenario_name = bench["scenario_name"]
    record.workload = bench["workload"]
    record.label_image = int(bench["label_image"])
    record.label_regions = bench["label_regions"]
    record.techniques = bench["techniques"]
    record.payload = bench["payload"]
    record.locations = bench["locations"]
    record.expected_detector_scope = bench["expected_detector_scope"]
    record.workload_ground_truth = bench["workload_ground_truth"]
    record.provenance = bench["provenance"]
    return record


def _enrich_benchmark_records(records: list[DatasetRecord]) -> list[DatasetRecord]:
    """Populate F2AF-Bench fields for all records."""
    return [_enrich_benchmark_record(record) for record in records]



def _scenario_coverage(records: list[DatasetRecord]) -> dict[str, list[str]]:
    """Return present and missing canonical F2AF-Bench scenario IDs."""
    canonical = [scenario.scenario_id for scenario in SCENARIOS]
    present = sorted({record.scenario_id for record in records})
    return {
        "scenario_ids": present,
        "missing_scenario_ids": [scenario_id for scenario_id in canonical if scenario_id not in present],
    }

def _requires_population(technique_class) -> bool:
    return technique_class.__name__ in POPULATION_DEPENDENT_TECHNIQUES


# ---------------------------------------------------------------------------
# Main dataset generation
# ---------------------------------------------------------------------------

def generate_dataset(
    config: ExperimentConfig,
    dry_run: bool = False,
    use_real: bool = False,
    out_dir: Path = DATASET_DIR,
    force_recreate: bool = False,
) -> dict:
    """
    Generate the full Phase 2 six-technique (T1–T6) labelled dataset manifest.

    Parameters
    ----------
    config : ExperimentConfig
    dry_run : bool
        If True, generate 1 image per size (fast smoke test).
    use_real : bool
        Use RealImageFactory (Linux + mkfs.f2fs) for real F2FS images.
    out_dir : Path
        Root directory for the dataset.
    force_recreate : bool
        If True, delete existing dataset and regenerate from scratch.

    Returns
    -------
    dict
        Dataset manifest with all records and summary statistics.
    """
    manifest_path = out_dir / "dataset_manifest.json"
    if manifest_path.exists() and not force_recreate and not dry_run:
        logger.info("Dataset manifest already exists at %s — skipping regeneration.", manifest_path)
        return json.loads(manifest_path.read_text())

    if force_recreate and out_dir.exists():
        shutil.rmtree(out_dir)

    (out_dir / "clean").mkdir(parents=True, exist_ok=True)
    (out_dir / "tampered").mkdir(parents=True, exist_ok=True)

    n_per_size = 1 if dry_run else config.n_images_per_size
    design = dataset_design_summary(config, n_per_size=n_per_size)
    records: list[DatasetRecord] = []
    record_id = 0
    errors = 0

    if use_real:
        try:
            factory = RealImageFactory(config.images_dir)
        except Exception:
            logger.warning("RealImageFactory unavailable — using MockImageFactory.")
            factory = MockImageFactory(config.images_dir)
    else:
        factory = MockImageFactory(config.images_dir)

    # ---- Phase 1: create N clean images per size, populate, record ----
    clean_image_map: dict[tuple, tuple[Path, bool]] = {}  # (size_mb, idx) -> (clean path, populated)

    for size_mb in config.image_sizes_mb:
        for idx in range(n_per_size):
            seed = config.seed_for(size_mb, idx)
            t0 = time.monotonic()

            try:
                img_path = factory.create(size_mb=size_mb, seed=seed, index=idx)
            except Exception as e:
                logger.warning("Image creation failed (%d MiB, idx=%d): %s", size_mb, idx, e)
                errors += 1
                continue

            sha_clean = _sha256(img_path)

            # Try to populate (Linux only)
            populated = False
            with tempfile.TemporaryDirectory() as tmpmnt:
                populated = _populate_image_linux(img_path, Path(tmpmnt))

            # Copy clean version into dataset/clean/
            clean_copy = out_dir / "clean" / f"clean_{size_mb}mb_{idx:03d}.img"
            shutil.copy(img_path, clean_copy)
            clean_image_map[(size_mb, idx)] = (clean_copy, populated)

            rec = DatasetRecord(
                record_id=record_id,
                split="clean",
                label=0,
                technique=None,
                payload_type=None,
                payload_size_bytes=0,
                image_size_mb=size_mb,
                image_index=idx,
                seed=seed,
                sha256_clean=sha_clean,
                sha256_tampered=None,
                capacity_bytes=0,
                write_success=False,
                fidelity=1.0,
                image_path=str(clean_copy.relative_to(out_dir)),
                populated=populated,
                population_available=populated,
            )
            records.append(rec)
            record_id += 1

            try:
                img_path.unlink(missing_ok=True)
            except Exception:
                pass

            logger.info(
                "Clean %d MiB idx=%d  sha=%s  populated=%s  (%.1fs)",
                size_mb, idx, sha_clean[:12], populated, time.monotonic() - t0
            )

    # ---- Phase 2: inject each technique × payload_type into clean copies ----
    for (size_mb, idx), (clean_copy, populated) in clean_image_map.items():
        seed = config.seed_for(size_mb, idx)
        sha_clean = _sha256(clean_copy)

        for TClass in ALL_TECHNIQUES:
            requires_population = _requires_population(TClass)
            # Measure capacity on a fresh read-only open
            cap = 0
            try:
                with F2FSImage(clean_copy, writable=False, seed=seed) as img:
                    cap = TClass(img, seed=seed).capacity()
            except Exception as e:
                logger.debug("capacity() failed %s: %s", TClass.name, e)

            for pt_name, passphrase, pt_size in PAYLOAD_TYPES:
                effective_size = min(pt_size, max(cap, 0))
                if effective_size < 8:
                    if requires_population and not populated:
                        skip_reason = "requires_populated_filesystem"
                    elif cap <= 0:
                        skip_reason = "no_capacity"
                    else:
                        skip_reason = "capacity_below_min_payload"
                    rec = DatasetRecord(
                        record_id=record_id,
                        split="tampered",
                        label=1,
                        technique=TClass.name,
                        payload_type=pt_name,
                        payload_size_bytes=0,
                        image_size_mb=size_mb,
                        image_index=idx,
                        seed=seed,
                        sha256_clean=sha_clean,
                        sha256_tampered=sha_clean,
                        capacity_bytes=cap,
                        write_success=False,
                        fidelity=0.0,
                        image_path="",
                        populated=populated,
                        requires_population=requires_population,
                        population_available=populated,
                        skip_reason=skip_reason,
                    )
                    records.append(rec)
                    record_id += 1
                    continue

                payload = _build_payload(pt_name, passphrase, effective_size)

                # Work on a fresh copy of the clean image for each injection
                work_copy = out_dir / "tampered" / (
                    f"tampered_{size_mb}mb_{idx:03d}_{TClass.__name__}_{pt_name}.img"
                )
                shutil.copy(clean_copy, work_copy)

                write_ok = False
                fidelity = 0.0
                sha_tampered = sha_clean

                try:
                    with F2FSImage(work_copy, writable=True, seed=seed) as wimg:
                        TClass(wimg, seed=seed).write(payload)
                    write_ok = True
                    sha_tampered = _sha256(work_copy)

                    # Verify roundtrip
                    with F2FSImage(work_copy, writable=False, seed=seed) as rimg:
                        recovered = TClass(rimg, seed=seed).read() or b""
                    fidelity = _byte_recovery_rate(recovered, payload)
                except Exception as e:
                    logger.debug(
                        "Technique %s failed on %d MiB idx=%d pt=%s: %s",
                        TClass.name, size_mb, idx, pt_name, e
                    )
                    if work_copy.exists():
                        work_copy.unlink(missing_ok=True)
                    work_copy = Path("")

                rec = DatasetRecord(
                    record_id=record_id,
                    split="tampered",
                    label=1,
                    technique=TClass.name,
                    payload_type=pt_name,
                    payload_size_bytes=len(payload),
                    image_size_mb=size_mb,
                    image_index=idx,
                    seed=seed,
                    sha256_clean=sha_clean,
                    sha256_tampered=sha_tampered,
                    capacity_bytes=cap,
                    write_success=write_ok,
                    fidelity=fidelity,
                    image_path=str(work_copy.relative_to(out_dir)) if work_copy.name else "",
                    populated=populated,
                    requires_population=requires_population,
                    population_available=populated,
                    skip_reason=None if write_ok else "write_failed",
                )
                records.append(rec)
                record_id += 1

                logger.info(
                    "  %-20s  %-15s  %dB  write=%s  fidelity=%.1f%%",
                    TClass.name, pt_name, len(payload),
                    "OK" if write_ok else "FAIL", fidelity * 100
                )

    # ---- Summary statistics ----
    n_clean     = sum(1 for r in records if r.label == 0)
    n_tampered  = sum(1 for r in records if r.label == 1)
    n_write_ok  = sum(1 for r in records if r.label == 1 and r.write_success)
    n_skipped   = sum(1 for r in records if r.label == 1 and r.skip_reason)
    avg_fid     = (
        sum(r.fidelity for r in records if r.label == 1 and r.write_success)
        / max(n_write_ok, 1)
    )

    # Per-technique write success
    tech_stats: dict = {}
    for TClass in ALL_TECHNIQUES:
        t_recs = [r for r in records if r.technique == TClass.name]
        ok = sum(1 for r in t_recs if r.write_success)
        skipped = sum(1 for r in t_recs if r.skip_reason)
        tech_stats[TClass.name] = {
            "total_records": len(t_recs),
            "write_success": ok,
            "skipped": skipped,
            "requires_population": _requires_population(TClass),
            "write_success_rate": round(ok / max(len(t_recs), 1), 4),
            "avg_fidelity": round(
                sum(r.fidelity for r in t_recs if r.write_success) / max(ok, 1), 4
            ),
        }

    records = _enrich_benchmark_records(records)
    scenario_coverage = _scenario_coverage(records)
    manifest = {
        "schema_version": DATASET_SCHEMA_VERSION,
        "benchmark_schema_version": BENCHMARK_SCHEMA_VERSION,
        "phase": "phase2_tifs_benchmark",
        "benchmark_name": "F2AF-Bench",
        "design": design,
        "benchmark_design": scenario_design_summary(),
        **scenario_coverage,
        "n_records":   len(records),
        "n_clean":     n_clean,
        "n_tampered":  n_tampered,
        "n_write_ok":  n_write_ok,
        "n_skipped":   n_skipped,
        "write_success_rate": round(n_write_ok / max(n_tampered, 1), 4),
        "avg_fidelity": round(avg_fid, 4),
        "errors": errors,
        "dry_run": dry_run,
        "payload_types": [p[0] for p in PAYLOAD_TYPES],
        "techniques": technique_names(),
        "population_dependent_techniques": sorted(POPULATION_DEPENDENT_TECHNIQUES),
        "technique_stats": tech_stats,
        "records": [r.to_dict() for r in records],
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2))
    logger.info(
        "Dataset manifest saved: %d records (%d clean + %d tampered, "
        "write_ok=%d, avg_fidelity=%.1f%%)",
        len(records), n_clean, n_tampered, n_write_ok, avg_fid * 100
    )
    return manifest


def _summarize_records(
    records: list[DatasetRecord],
    design: dict,
    dry_run: bool,
    errors: int,
    batched: bool = False,
    keep_images: bool = True,
) -> dict:
    """Build the Phase 2 manifest summary from scored dataset records."""
    n_clean = sum(1 for r in records if r.label == 0)
    n_tampered = sum(1 for r in records if r.label == 1)
    n_write_ok = sum(1 for r in records if r.label == 1 and r.write_success)
    n_skipped = sum(1 for r in records if r.label == 1 and r.skip_reason)
    avg_fid = (
        sum(r.fidelity for r in records if r.label == 1 and r.write_success)
        / max(n_write_ok, 1)
    )

    tech_stats: dict = {}
    for TClass in ALL_TECHNIQUES:
        t_recs = [r for r in records if r.technique == TClass.name]
        ok = sum(1 for r in t_recs if r.write_success)
        skipped = sum(1 for r in t_recs if r.skip_reason)
        tech_stats[TClass.name] = {
            "total_records": len(t_recs),
            "write_success": ok,
            "skipped": skipped,
            "requires_population": _requires_population(TClass),
            "write_success_rate": round(ok / max(len(t_recs), 1), 4),
            "avg_fidelity": round(
                sum(r.fidelity for r in t_recs if r.write_success) / max(ok, 1), 4
            ),
        }

    records = _enrich_benchmark_records(records)
    scenario_coverage = _scenario_coverage(records)
    return {
        "schema_version": DATASET_SCHEMA_VERSION,
        "benchmark_schema_version": BENCHMARK_SCHEMA_VERSION,
        "phase": "phase2_tifs_benchmark",
        "benchmark_name": "F2AF-Bench",
        "design": design,
        "benchmark_design": scenario_design_summary(),
        **scenario_coverage,
        "n_records": len(records),
        "n_clean": n_clean,
        "n_tampered": n_tampered,
        "n_write_ok": n_write_ok,
        "n_skipped": n_skipped,
        "write_success_rate": round(n_write_ok / max(n_tampered, 1), 4),
        "avg_fidelity": round(avg_fid, 4),
        "errors": errors,
        "dry_run": dry_run,
        "batched": batched,
        "keep_images": keep_images,
        "payload_types": [p[0] for p in PAYLOAD_TYPES],
        "techniques": technique_names(),
        "population_dependent_techniques": sorted(POPULATION_DEPENDENT_TECHNIQUES),
        "technique_stats": tech_stats,
        "records": [r.to_dict() for r in records],
    }


def generate_dataset_batched(
    config: ExperimentConfig,
    dry_run: bool = False,
    use_real: bool = False,
    out_dir: Path = DATASET_DIR,
    force_recreate: bool = False,
    keep_images: bool = False,
) -> dict:
    """
    Generate and score the Phase 2 dataset one clean image at a time.

    This mode is intended for full baseline or confirmatory runs on storage-constrained
    systems. It records the same manifest metrics as generate_dataset(), but
    deletes clean/tampered image copies after hashes and fidelity are scored
    unless keep_images=True.
    """
    manifest_path = out_dir / "dataset_manifest.json"
    if manifest_path.exists() and not force_recreate and not dry_run:
        logger.info("Dataset manifest already exists at %s - skipping regeneration.", manifest_path)
        return json.loads(manifest_path.read_text())

    if force_recreate and out_dir.exists():
        shutil.rmtree(out_dir)

    (out_dir / "clean").mkdir(parents=True, exist_ok=True)
    (out_dir / "tampered").mkdir(parents=True, exist_ok=True)

    n_per_size = 1 if dry_run else config.n_images_per_size
    design = dataset_design_summary(config, n_per_size=n_per_size)
    records: list[DatasetRecord] = []
    record_id = 0
    errors = 0

    if use_real:
        try:
            factory = RealImageFactory(config.images_dir)
        except Exception:
            logger.warning("RealImageFactory unavailable - using MockImageFactory.")
            factory = MockImageFactory(config.images_dir)
    else:
        factory = MockImageFactory(config.images_dir)

    for size_mb in config.image_sizes_mb:
        for idx in range(n_per_size):
            seed = config.seed_for(size_mb, idx)
            t0 = time.monotonic()
            source_img: Path | None = None
            clean_copy: Path | None = None

            try:
                source_img = factory.create(size_mb=size_mb, seed=seed, index=idx)
                with tempfile.TemporaryDirectory() as tmpmnt:
                    populated = _populate_image_linux(source_img, Path(tmpmnt))
                sha_clean = _sha256(source_img)

                clean_copy = out_dir / "clean" / f"clean_{size_mb}mb_{idx:03d}.img"
                shutil.copy(source_img, clean_copy)
                clean_image_path = str(clean_copy.relative_to(out_dir)) if keep_images else ""

                records.append(
                    DatasetRecord(
                        record_id=record_id,
                        split="clean",
                        label=0,
                        technique=None,
                        payload_type=None,
                        payload_size_bytes=0,
                        image_size_mb=size_mb,
                        image_index=idx,
                        seed=seed,
                        sha256_clean=sha_clean,
                        sha256_tampered=None,
                        capacity_bytes=0,
                        write_success=False,
                        fidelity=1.0,
                        image_path=clean_image_path,
                        populated=populated,
                        population_available=populated,
                    )
                )
                record_id += 1

                for TClass in ALL_TECHNIQUES:
                    requires_population = _requires_population(TClass)
                    cap = 0
                    try:
                        with F2FSImage(clean_copy, writable=False, seed=seed) as img:
                            cap = TClass(img, seed=seed).capacity()
                    except Exception as e:
                        logger.debug("capacity() failed %s: %s", TClass.name, e)

                    for pt_name, passphrase, pt_size in PAYLOAD_TYPES:
                        effective_size = min(pt_size, max(cap, 0))
                        if effective_size < 8:
                            if requires_population and not populated:
                                skip_reason = "requires_populated_filesystem"
                            elif cap <= 0:
                                skip_reason = "no_capacity"
                            else:
                                skip_reason = "capacity_below_min_payload"
                            records.append(
                                DatasetRecord(
                                    record_id=record_id,
                                    split="tampered",
                                    label=1,
                                    technique=TClass.name,
                                    payload_type=pt_name,
                                    payload_size_bytes=0,
                                    image_size_mb=size_mb,
                                    image_index=idx,
                                    seed=seed,
                                    sha256_clean=sha_clean,
                                    sha256_tampered=sha_clean,
                                    capacity_bytes=cap,
                                    write_success=False,
                                    fidelity=0.0,
                                    image_path="",
                                    populated=populated,
                                    requires_population=requires_population,
                                    population_available=populated,
                                    skip_reason=skip_reason,
                                )
                            )
                            record_id += 1
                            continue

                        payload = _build_payload(pt_name, passphrase, effective_size)
                        work_copy = out_dir / "tampered" / (
                            f"tampered_{size_mb}mb_{idx:03d}_{TClass.__name__}_{pt_name}.img"
                        )
                        shutil.copy(clean_copy, work_copy)

                        write_ok = False
                        fidelity = 0.0
                        sha_tampered = sha_clean
                        skip_reason = "write_failed"

                        try:
                            with F2FSImage(work_copy, writable=True, seed=seed) as wimg:
                                TClass(wimg, seed=seed).write(payload)
                            write_ok = True
                            sha_tampered = _sha256(work_copy)

                            with F2FSImage(work_copy, writable=False, seed=seed) as rimg:
                                recovered = TClass(rimg, seed=seed).read() or b""
                            fidelity = _byte_recovery_rate(recovered, payload)
                            skip_reason = None
                        except Exception as e:
                            logger.debug(
                                "Technique %s failed on %d MiB idx=%d pt=%s: %s",
                                TClass.name, size_mb, idx, pt_name, e,
                            )

                        image_path = (
                            str(work_copy.relative_to(out_dir))
                            if keep_images and work_copy.exists()
                            else ""
                        )
                        records.append(
                            DatasetRecord(
                                record_id=record_id,
                                split="tampered",
                                label=1,
                                technique=TClass.name,
                                payload_type=pt_name,
                                payload_size_bytes=len(payload),
                                image_size_mb=size_mb,
                                image_index=idx,
                                seed=seed,
                                sha256_clean=sha_clean,
                                sha256_tampered=sha_tampered,
                                capacity_bytes=cap,
                                write_success=write_ok,
                                fidelity=fidelity,
                                image_path=image_path,
                                populated=populated,
                                requires_population=requires_population,
                                population_available=populated,
                                skip_reason=skip_reason,
                            )
                        )
                        record_id += 1

                        if not keep_images:
                            work_copy.unlink(missing_ok=True)

                if not keep_images and clean_copy is not None:
                    clean_copy.unlink(missing_ok=True)

                logger.info(
                    "Batched %d MiB idx=%d sha=%s populated=%s (%.1fs)",
                    size_mb, idx, sha_clean[:12], populated, time.monotonic() - t0,
                )
            except Exception as e:
                logger.warning("Batched image failed (%d MiB, idx=%d): %s", size_mb, idx, e)
                errors += 1
            finally:
                if source_img is not None:
                    source_img.unlink(missing_ok=True)

    if not keep_images:
        for empty_dir in (out_dir / "clean", out_dir / "tampered"):
            try:
                empty_dir.rmdir()
            except OSError:
                pass

    manifest = _summarize_records(
        records,
        design,
        dry_run=dry_run,
        errors=errors,
        batched=True,
        keep_images=keep_images,
    )
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2))
    logger.info(
        "Batched dataset manifest saved: %d records (%d clean + %d tampered, write_ok=%d)",
        manifest["n_records"], manifest["n_clean"], manifest["n_tampered"], manifest["n_write_ok"],
    )
    return manifest



def export_feature_matrix(manifest: dict, out_path: Path, dataset_dir: Path) -> tuple[int, int]:
    """Export a compact numeric feature matrix from a dataset manifest.

    The image bytes remain separate; this helper serializes only reviewer-friendly
    manifest features useful for sanity checks and downstream benchmark loaders.
    """
    import numpy as np

    records = manifest.get("records") or []
    techniques = sorted({r.get("technique") for r in records if r.get("technique")})
    payload_types = sorted({r.get("payload_type") for r in records if r.get("payload_type")})
    technique_index = {name: i + 1 for i, name in enumerate(techniques)}
    payload_index = {name: i + 1 for i, name in enumerate(payload_types)}

    rows: list[list[float]] = []
    skipped = 0
    for record in records:
        try:
            rows.append([
                float(record.get("label") or 0),
                float(record.get("image_size_mb") or 0),
                float(record.get("payload_size_bytes") or 0),
                float(record.get("capacity_bytes") or 0),
                float(bool(record.get("write_success"))),
                float(record.get("fidelity") or 0.0),
                float(bool(record.get("populated"))),
                float(bool(record.get("requires_population"))),
                float(bool(record.get("population_available"))),
                float(technique_index.get(record.get("technique"), 0)),
                float(payload_index.get(record.get("payload_type"), 0)),
            ])
        except (TypeError, ValueError):
            skipped += 1

    matrix = np.asarray(rows, dtype=np.float32)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        out_path,
        X=matrix,
        columns=np.asarray([
            "label",
            "image_size_mb",
            "payload_size_bytes",
            "capacity_bytes",
            "write_success",
            "fidelity",
            "populated",
            "requires_population",
            "population_available",
            "technique_id",
            "payload_type_id",
        ], dtype=object),
        techniques=np.asarray(techniques, dtype=object),
        payload_types=np.asarray(payload_types, dtype=object),
        dataset_dir=str(dataset_dir),
    )
    return int(matrix.shape[0]), skipped



# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="F2AF dataset generator")
    ap.add_argument("--dry-run",  action="store_true", help="1 image per size (fast test)")
    ap.add_argument("--real",     action="store_true", help="Use RealImageFactory (Linux)")
    ap.add_argument("--force",    action="store_true", help="Delete existing dataset first")
    ap.add_argument("--features", action="store_true", help="Also export feature matrix NPZ")
    ap.add_argument("--batched", action="store_true", help="Generate one image group at a time")
    ap.add_argument("--keep-images", action="store_true", help="Keep clean/tampered images in batched mode")
    ap.add_argument("--n-per-size", type=int, default=None, help="Override clean seed count per image size; use 100 for the confirmatory dataset tier")
    ap.add_argument(
        "--sizes",
        default=None,
        help="Comma-separated image sizes in MiB to generate (e.g. '64'). "
             "Default: all configured sizes (64,256,1024). Use '64' for the "
             "publishable benchmark tier without materialising ~1 TB of images.",
    )
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    if args.sizes:
        sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
        config = ExperimentConfig(image_sizes_mb=sizes)
    else:
        config = ExperimentConfig()
    if args.n_per_size is not None:
        if args.n_per_size < 1:
            ap.error("--n-per-size must be >= 1")
        config.n_images_per_size = args.n_per_size

    if args.batched:
        manifest = generate_dataset_batched(
            config=config,
            dry_run=args.dry_run,
            use_real=args.real,
            force_recreate=args.force,
            keep_images=args.keep_images,
        )
    else:
        manifest = generate_dataset(
            config=config,
            dry_run=args.dry_run,
            use_real=args.real,
            force_recreate=args.force,
        )

    if args.features:
        n, sk = export_feature_matrix(
            manifest, DATASET_DIR / "features.npz", DATASET_DIR
        )
        print(f"Feature matrix: {n} samples exported, {sk} skipped.")

    print("\nDataset summary:")
    for k in ["n_records", "n_clean", "n_tampered", "n_write_ok", "n_skipped",
              "write_success_rate", "avg_fidelity"]:
        print(f"  {k:25s} {manifest[k]}")
