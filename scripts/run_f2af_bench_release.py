#!/usr/bin/env python3
"""Run F2AF corpus release tiers safely.

The workflow intentionally separates outputs:
  - mini: keeps 64 MiB corpus images for reviewer provenance checks
  - statistical: auto-deletes images after corpus manifest information is recorded
  - scalability: auto-deletes 1024 MiB images after corpus manifest information is recorded

Generated outputs remain under data/ and are ignored by Git.
"""

from __future__ import annotations

import argparse
import json
import shutil
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from experiments.config import ExperimentConfig
from experiments.exp_dataset import (
    FS_ACTIVITY_SCRIPT,
    _byte_recovery_rate,
    _populate_image_linux,
    _sha256,
    generate_dataset_batched,
)
from experiments.image_factory import MockImageFactory, RealImageFactory
from f2af import __version__
from f2af.benchmark.scenarios import (
    MULTI_TECHNIQUE_COMBINATIONS,
    SCENARIOS,
    build_benchmark_record,
    dataset_card,
    scenario_design_summary,
)
from f2af.crypto.engine import encrypt
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES


@dataclass(frozen=True)
class ReleaseTier:
    name: str
    sizes_mb: list[int]
    n_per_size: int
    keep_images: bool
    description: str


TIERS: dict[str, ReleaseTier] = {
    "mini": ReleaseTier(
        name="mini",
        sizes_mb=[64],
        n_per_size=5,
        keep_images=True,
        description="Retained provenance sample set with actual corpus images.",
    ),
    "statistical": ReleaseTier(
        name="statistical",
        sizes_mb=[64, 256],
        n_per_size=20,
        keep_images=False,
        description="Statistical corpus manifest tier; images auto-deleted after metadata capture.",
    ),
    "scalability": ReleaseTier(
        name="scalability",
        sizes_mb=[1024],
        n_per_size=5,
        keep_images=False,
        description="1024 MiB corpus scalability tier; images auto-deleted after metadata capture.",
    ),
}

TECHNIQUE_BY_KEY = {
    "nat": ALL_TECHNIQUES[0],
    "checkpoint": ALL_TECHNIQUES[1],
    "sit": ALL_TECHNIQUES[2],
    "orphan": ALL_TECHNIQUES[3],
    "nodesl": ALL_TECHNIQUES[4],
    "segment": ALL_TECHNIQUES[5],
}


def _canonical_scenario_ids() -> list[str]:
    return [scenario.scenario_id for scenario in SCENARIOS]


def _missing_scenario_ids(records: list[dict]) -> list[str]:
    present = {record.get("scenario_id") for record in records}
    return [scenario_id for scenario_id in _canonical_scenario_ids() if scenario_id not in present]


def _payload(kind: str, size: int, seed: int) -> bytes:
    import hashlib
    import random

    if kind == "sparse":
        rng = random.Random(seed ^ 0x5A17E)
        data = bytearray(size)
        n_nonzero = max(1, int(size * 0.02))
        for pos in rng.sample(range(size), min(n_nonzero, size)):
            data[pos] = rng.randint(1, 255)
        return bytes(data)
    raw = b""
    h = hashlib.sha256(f"f2af-corpus:{kind}:{seed}:{size}".encode())
    while len(raw) < size:
        raw += h.digest()
        h = hashlib.sha256(h.digest())
    raw = raw[:size]
    if kind == "aes256gcm":
        return encrypt(raw, "f2af_bench_release")
    return raw


def _factory(output_dir: Path, use_real: bool):
    if use_real:
        try:
            return RealImageFactory(output_dir)
        except Exception:
            return MockImageFactory(output_dir)
    return MockImageFactory(output_dir)


def _write_one_or_many(image_path: Path, technique_keys: list[str], payload_kind: str, seed: int) -> tuple[list[str], int, float]:
    successes: list[str] = []
    total_capacity = 0
    fidelity_values: list[float] = []
    with F2FSImage(image_path, writable=True, seed=seed) as img:
        for offset, key in enumerate(technique_keys):
            tclass = TECHNIQUE_BY_KEY[key]
            technique = tclass(img, seed=seed + offset)
            capacity = technique.capacity()
            total_capacity += max(capacity, 0)
            if capacity < 16:
                continue
            payload_size = min(512, max(8, capacity - 4))
            if payload_kind == "aes256gcm":
                payload_size = min(512, capacity - 64)
                if payload_size < 8:
                    continue
            payload = _payload(payload_kind, payload_size, seed + offset)
            if len(payload) + 4 > capacity:
                continue
            try:
                technique.write(payload)
                recovered = technique.read() or b""
            except Exception:
                continue
            fidelity_values.append(_byte_recovery_rate(recovered, payload))
            successes.append(key)
    fidelity = round(sum(fidelity_values) / max(len(fidelity_values), 1), 4)
    return successes, total_capacity, fidelity


def _record(
    *,
    record_id: int,
    scenario_id: str,
    techniques: list[str],
    payload_type: str | None,
    payload_size: int,
    seed: int,
    image_path: Path,
    clean_sha: str,
    capacity: int,
    write_success: bool,
    image_size_mb: int = 64,
) -> dict:
    tampered_sha = _sha256(image_path) if image_path.exists() else None
    bench = build_benchmark_record(
        record_id=record_id,
        scenario_id=scenario_id,
        techniques=techniques,
        payload_type=payload_type,
        payload_size_bytes=payload_size,
        fill_ratio=None,
        image_size_mb=image_size_mb,
        seed=seed,
        sha256_clean=clean_sha,
        sha256_tampered=tampered_sha,
        capacity_bytes=capacity,
        write_success=write_success,
        generator_version=__version__,
        workload_script=FS_ACTIVITY_SCRIPT if scenario_id in {"S1_benign_heavy_workload", "S5_realistic_workload_tamper", "S6_multi_technique_attacker"} else None,
        skip_reason=None if (write_success or not techniques) else "write_failed",
    )
    bench["image_path"] = str(image_path)
    return bench


def run_complete_mini(root: Path, use_real: bool, force: bool) -> dict:
    out_dir = root / "f2af_metadata_hiding_corpus_complete_mini_n2_64mb"
    if force and out_dir.exists():
        shutil.rmtree(out_dir)
    for subdir in ["clean", "tampered", "working_images"]:
        (out_dir / subdir).mkdir(parents=True, exist_ok=True)
    factory = _factory(out_dir / "working_images", use_real=use_real)
    records: list[dict] = []
    record_id = 0
    t0 = time.monotonic()

    def create_clean(seed: int, idx: int, scenario_id: str, heavy: bool) -> tuple[Path, str]:
        source = factory.create(size_mb=64, seed=seed, index=idx)
        if heavy:
            import tempfile
            with tempfile.TemporaryDirectory() as tmpmnt:
                _populate_image_linux(source, Path(tmpmnt))
        dest = out_dir / "clean" / f"{scenario_id}_{idx:03d}.img"
        shutil.copy2(source, dest)
        source.unlink(missing_ok=True)
        return dest, _sha256(dest)

    clean_sources: dict[tuple[str, int], tuple[Path, str]] = {}
    for idx in range(2):
        for scenario_id, heavy in [("S0_clean_baseline", False), ("S1_benign_heavy_workload", True)]:
            seed = 42000 + idx + (1000 if heavy else 0)
            clean_path, clean_sha = create_clean(seed, idx, scenario_id, heavy)
            records.append(_record(
                record_id=record_id, scenario_id=scenario_id, techniques=[], payload_type=None,
                payload_size=0, seed=seed, image_path=clean_path, clean_sha=clean_sha,
                capacity=0, write_success=False,
            ))
            record_id += 1
            clean_sources[(scenario_id, idx)] = (clean_path, clean_sha)

    single_specs = [
        ("S2_single_technique_tamper", "S0_clean_baseline", "raw"),
        ("S3_encrypted_payload_case", "S0_clean_baseline", "aes256gcm"),
        ("S4_sparse_evasion_case", "S0_clean_baseline", "sparse"),
        ("S5_realistic_workload_tamper", "S1_benign_heavy_workload", "aes256gcm"),
    ]
    for scenario_id, source_scenario, payload_kind in single_specs:
        for idx in range(2):
            source, clean_sha = clean_sources[(source_scenario, idx)]
            for key in TECHNIQUE_BY_KEY:
                work = out_dir / "tampered" / f"{scenario_id}_{idx:03d}_{key}.img"
                shutil.copy2(source, work)
                successes, capacity, fidelity = _write_one_or_many(work, [key], payload_kind, 52000 + idx)
                records.append(_record(
                    record_id=record_id, scenario_id=scenario_id, techniques=successes,
                    payload_type=payload_kind, payload_size=512, seed=52000 + idx,
                    image_path=work, clean_sha=clean_sha, capacity=capacity,
                    write_success=bool(successes),
                ))
                records[-1]["fidelity"] = fidelity
                record_id += 1

    for idx in range(2):
        source, clean_sha = clean_sources[("S1_benign_heavy_workload", idx)]
        for combo in MULTI_TECHNIQUE_COMBINATIONS:
            work = out_dir / "tampered" / f"S6_multi_technique_attacker_{idx:03d}_{'_'.join(combo)}.img"
            shutil.copy2(source, work)
            successes, capacity, fidelity = _write_one_or_many(work, list(combo), "aes256gcm", 62000 + idx)
            records.append(_record(
                record_id=record_id, scenario_id="S6_multi_technique_attacker", techniques=successes,
                payload_type="aes256gcm", payload_size=512 * len(combo), seed=62000 + idx,
                image_path=work, clean_sha=clean_sha, capacity=capacity,
                write_success=bool(successes),
            ))
            records[-1]["fidelity"] = fidelity
            record_id += 1

    _copy_reference_files(out_dir)
    missing_scenario_ids = _missing_scenario_ids(records)
    if missing_scenario_ids:
        raise RuntimeError(f"complete-mini tier missing scenario IDs: {missing_scenario_ids}")
    manifest = {
        "benchmark_name": "F2AF-Bench",
        "benchmark_schema_version": "f2af-bench-1.0",
        "tier": "complete_mini",
        "n_records": len(records),
        "n_clean": sum(1 for r in records if r["label_image"] == 0),
        "n_tampered": sum(1 for r in records if r["label_image"] == 1),
        "n_write_ok": sum(1 for r in records if r["write_success"]),
        "n_skipped": sum(1 for r in records if r["skip_reason"]),
        "scenario_ids": _canonical_scenario_ids(),
        "missing_scenario_ids": missing_scenario_ids,
        "benchmark_design": scenario_design_summary(),
        "records": records,
    }
    (out_dir / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    summary = {
        "tier": "complete_mini",
        "output_dir": str(out_dir),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "f2af_version": __version__,
        "manifest": {k: manifest[k] for k in ["n_records", "n_clean", "n_tampered", "n_write_ok", "n_skipped", "scenario_ids"]},
    }
    (out_dir / "release_tier_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _copy_reference_files(out_dir: Path) -> None:
    refs = out_dir / "reference"
    refs.mkdir(parents=True, exist_ok=True)
    (refs / "dataset_card.json").write_text(json.dumps(dataset_card(), indent=2), encoding="utf-8")
    (refs / "scenario_catalog.json").write_text(
        json.dumps(scenario_design_summary(), indent=2), encoding="utf-8"
    )
    for source in [Path("DATASET_CARD.md"), Path("schemas")]:
        if source.is_file():
            shutil.copy2(source, refs / source.name)
        elif source.is_dir():
            dest = refs / source.name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(source, dest)


def run_tier(tier: ReleaseTier, root: Path, use_real: bool, force: bool) -> dict:
    out_dir = root / f"f2af_metadata_hiding_corpus_{tier.name}_n{tier.n_per_size}_{'_'.join(map(str, tier.sizes_mb))}mb"
    if force and out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cfg = ExperimentConfig(image_sizes_mb=tier.sizes_mb, n_images_per_size=tier.n_per_size)
    cfg.images_dir = out_dir / "working_images"
    t0 = time.monotonic()
    manifest = generate_dataset_batched(
        config=cfg,
        dry_run=False,
        use_real=use_real,
        out_dir=out_dir,
        force_recreate=force,
        keep_images=tier.keep_images,
    )
    elapsed_s = round(time.monotonic() - t0, 2)
    _copy_reference_files(out_dir)

    summary = {
        "tier": asdict(tier),
        "output_dir": str(out_dir),
        "elapsed_s": elapsed_s,
        "f2af_version": __version__,
        "manifest": {
            "n_records": manifest.get("n_records"),
            "n_clean": manifest.get("n_clean"),
            "n_tampered": manifest.get("n_tampered"),
            "n_write_ok": manifest.get("n_write_ok"),
            "n_skipped": manifest.get("n_skipped"),
            "scenario_ids": manifest.get("scenario_ids"),
            "missing_scenario_ids": manifest.get("missing_scenario_ids"),
            "write_success_rate": manifest.get("write_success_rate"),
            "avg_fidelity": manifest.get("avg_fidelity"),
            "keep_images": manifest.get("keep_images"),
        },
    }
    (out_dir / "release_tier_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run F2AF corpus release tiers")
    parser.add_argument(
        "--tier",
        choices=["all", "complete-mini", *TIERS.keys()],
        default="all",
        help="Tier to run. Default: all.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path("data/corpus_release"),
        help="Root directory for separated corpus release outputs.",
    )
    parser.add_argument("--mock", action="store_true", help="Use mock images instead of real mkfs.f2fs images")
    parser.add_argument("--force", action="store_true", help="Delete existing selected tier output before running")
    args = parser.parse_args()

    args.output_root.mkdir(parents=True, exist_ok=True)
    summaries = []
    if args.tier == "complete-mini":
        summaries.append(run_complete_mini(args.output_root, use_real=not args.mock, force=args.force))
    else:
        selected = list(TIERS.values()) if args.tier == "all" else [TIERS[args.tier]]
        for tier in selected:
            summaries.append(run_tier(tier, args.output_root, use_real=not args.mock, force=args.force))

    summary_path = args.output_root / "release_run_summary.json"
    summary_path.write_text(json.dumps({"tiers": summaries}, indent=2), encoding="utf-8")
    print(f"Wrote release run summary to {summary_path}")
    for summary in summaries:
        tier_value = summary["tier"]
        tier_name = tier_value.get("name", "unknown") if isinstance(tier_value, dict) else str(tier_value)
        print(f"{tier_name}: {summary['output_dir']} ({summary['elapsed_s']}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
