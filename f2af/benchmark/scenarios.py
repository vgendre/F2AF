"""Scenario catalog and manifest helpers for F2AF-Bench."""

from __future__ import annotations

import hashlib
import platform
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BENCHMARK_SCHEMA_VERSION = "f2af-bench-1.0"

REGIONS = ("nat", "checkpoint", "sit", "orphan", "node_page", "segment")

TECHNIQUE_TO_REGION = {
    "nat": "nat",
    "NAT Manipulation": "nat",
    "NATManipulation": "nat",
    "checkpoint": "checkpoint",
    "Checkpoint Abuse": "checkpoint",
    "CheckpointAbuse": "checkpoint",
    "sit": "sit",
    "SIT Slack": "sit",
    "SITSlack": "sit",
    "orphan": "orphan",
    "Orphan Inode Misuse": "orphan",
    "OrphanInodeMisuse": "orphan",
    "nodesl": "node_page",
    "node_page": "node_page",
    "Node Page Slack": "node_page",
    "NodePageSlack": "node_page",
    "segment": "segment",
    "Segment Hiding": "segment",
    "SegmentHiding": "segment",
}


@dataclass(frozen=True)
class BenchmarkScenario:
    """One F2AF-Bench benchmark scenario."""

    scenario_id: str
    name: str
    scenario_type: str
    workload: str
    purpose: str
    label_image: int
    allows_multiple_techniques: bool = False
    payload_focus: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SCENARIOS: tuple[BenchmarkScenario, ...] = (
    BenchmarkScenario(
        "S0_clean_baseline",
        "clean_baseline",
        "type3_multi_scenario",
        "clean",
        "False-positive baseline on clean F2FS images.",
        0,
    ),
    BenchmarkScenario(
        "S1_benign_heavy_workload",
        "benign_heavy_workload",
        "type3_multi_scenario",
        "heavy",
        "False-positive baseline under realistic benign filesystem activity.",
        0,
    ),
    BenchmarkScenario(
        "S2_single_technique_tamper",
        "single_technique_tamper",
        "type1_single_technique",
        "clean",
        "Controlled per-technique tamper benchmark.",
        1,
    ),
    BenchmarkScenario(
        "S3_encrypted_payload_case",
        "encrypted_payload_case",
        "type1_single_technique",
        "clean",
        "Encrypted covert payload benchmark.",
        1,
        payload_focus="aes256gcm",
    ),
    BenchmarkScenario(
        "S4_sparse_evasion_case",
        "sparse_evasion_case",
        "type1_single_technique",
        "clean",
        "Sparse and low-entropy payload case.",
        1,
        payload_focus="sparse",
    ),
    BenchmarkScenario(
        "S5_realistic_workload_tamper",
        "realistic_workload_tamper",
        "type1_single_technique",
        "heavy",
        "Benign heavy workload followed by one hiding technique.",
        1,
    ),
    BenchmarkScenario(
        "S6_multi_technique_attacker",
        "multi_technique_attacker",
        "type2_multi_technique",
        "heavy",
        "Compound attacker benchmark with multiple hidden F2FS regions.",
        1,
        allows_multiple_techniques=True,
    ),
)

SCENARIO_BY_ID = {scenario.scenario_id: scenario for scenario in SCENARIOS}

MULTI_TECHNIQUE_COMBINATIONS: tuple[tuple[str, ...], ...] = (
    ("nat", "sit"),
    ("checkpoint", "orphan"),
    ("nodesl", "segment"),
    ("nat", "checkpoint", "sit"),
    ("nat", "checkpoint", "sit", "orphan", "nodesl", "segment"),
)


def _script_sha256(script: str | None) -> str | None:
    if script is None:
        return None
    return hashlib.sha256(script.encode("utf-8")).hexdigest()


def canonical_region(technique: str) -> str:
    """Return the canonical benchmark region for a technique name/key."""
    try:
        return TECHNIQUE_TO_REGION[technique]
    except KeyError as exc:
        raise ValueError(f"Unknown F2AF-Bench technique label: {technique}") from exc


def label_regions_for(techniques: list[str] | tuple[str, ...] | None) -> dict[str, int]:
    """Build six-region binary labels from applied technique names."""
    labels = dict.fromkeys(REGIONS, 0)
    for technique in techniques or []:
        labels[canonical_region(technique)] = 1
    return labels


def expected_detector_scope(techniques: list[str] | tuple[str, ...] | None) -> dict[str, list[str]]:
    """
    Return detector applicability for the applied regions.

    This legacy benchmark helper returns intended region labels, not validated
    scan coverage. Native E3 uses the actual returned detector scope/status.
    In particular, native D2 does not scan segment payload content, and native
    D1/D3 leave unsupported baseline regions inconclusive.
    """
    positive = {region for region, value in label_regions_for(techniques).items() if value}
    d1_d3_regions = {"nat", "checkpoint", "sit", "orphan", "node_page"}
    return {
        "D1_entropy": sorted(positive & d1_d3_regions),
        "D2_structural": sorted(positive),
        "D3_markov": sorted(positive & d1_d3_regions),
    }


def workload_ground_truth(profile: str, script: str | None = None) -> dict[str, Any]:
    """Return benchmark workload provenance fields."""
    if profile == "heavy":
        return {
            "profile": "heavy",
            "script_sha256": _script_sha256(script),
            "created_files": 5,
            "modified_files": 0,
            "deleted_files": 2,
            "sync_count": 1,
        }
    return {
        "profile": profile,
        "script_sha256": _script_sha256(script),
        "created_files": 0,
        "modified_files": 0,
        "deleted_files": 0,
        "sync_count": 0,
    }


def provenance_ground_truth(
    seed: int,
    image_size_mb: int,
    sha256_clean: str,
    sha256_tampered: str | None,
    generator_version: str,
) -> dict[str, Any]:
    """Return reproducibility provenance for one manifest record."""
    return {
        "seed": seed,
        "image_size_mb": image_size_mb,
        "sha256_clean": sha256_clean,
        "sha256_tampered": sha256_tampered,
        "generator_version": generator_version,
        "kernel": platform.release(),
        "python": platform.python_version(),
        "platform": platform.platform(),
    }


def build_benchmark_record(
    *,
    record_id: int | str,
    scenario_id: str,
    techniques: list[str] | None,
    payload_type: str | None,
    payload_size_bytes: int,
    fill_ratio: float | None,
    image_size_mb: int,
    seed: int,
    sha256_clean: str,
    sha256_tampered: str | None,
    capacity_bytes: int,
    write_success: bool,
    generator_version: str,
    workload_script: str | None = None,
    locations: list[dict[str, Any]] | None = None,
    skip_reason: str | None = None,
) -> dict[str, Any]:
    """Build a complete F2AF-Bench manifest record."""
    scenario = SCENARIO_BY_ID[scenario_id]
    techs = list(techniques or [])
    label_image = scenario.label_image if write_success or not techs else 0
    label_regions = label_regions_for(techs) if write_success else label_regions_for([])
    return {
        "record_id": record_id,
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "scenario_type": scenario.scenario_type,
        "scenario_id": scenario.scenario_id,
        "scenario_name": scenario.name,
        "workload": scenario.workload,
        "label_image": label_image,
        "label_regions": label_regions,
        "techniques": techs,
        "payload": {
            "type": payload_type,
            "size_bytes": payload_size_bytes,
            "fill_ratio": fill_ratio,
            "sha256_embedded": None,
            "passphrase_stored": False,
        },
        "locations": list(locations or []),
        "expected_detector_scope": expected_detector_scope(techs) if write_success else expected_detector_scope([]),
        "workload_ground_truth": workload_ground_truth(scenario.workload, workload_script),
        "provenance": provenance_ground_truth(
            seed=seed,
            image_size_mb=image_size_mb,
            sha256_clean=sha256_clean,
            sha256_tampered=sha256_tampered,
            generator_version=generator_version,
        ),
        "capacity_bytes": capacity_bytes,
        "write_success": write_success,
        "skip_reason": skip_reason,
    }


def scenario_design_summary() -> dict[str, Any]:
    """Return the benchmark design summary for manifests and docs."""
    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "benchmark_name": "F2AF-Bench",
        "regions": list(REGIONS),
        "scenarios": [scenario.to_dict() for scenario in SCENARIOS],
        "multi_technique_combinations": [list(c) for c in MULTI_TECHNIQUE_COMBINATIONS],
        "ground_truth_levels": [
            "image",
            "region",
            "technique",
            "payload",
            "location",
            "workload",
            "provenance",
            "detector_scope",
        ],
    }


def dataset_card() -> dict[str, Any]:
    """Return a compact machine-readable dataset-card summary."""
    return {
        "name": "F2AF-Bench",
        "purpose": (
            "Hybrid region-labeled benchmark for F2FS below-VFS anti-forensic "
            "hiding and detection."
        ),
        "intended_use": [
            "academic review",
            "forensic detector evaluation",
            "controlled anti-forensic benchmark reproduction",
        ],
        "contains_personal_data": False,
        "generated_data_policy": "Generated images and results are maintained outside the code repository.",
        "schema_version": BENCHMARK_SCHEMA_VERSION,
    }


def write_reference_files(output_dir: Path) -> None:
    """Write scenario, schema, and dataset-card JSON files."""
    import json

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "scenario_catalog.json").write_text(
        json.dumps(scenario_design_summary(), indent=2),
        encoding="utf-8",
    )
    (output_dir / "dataset_card.json").write_text(
        json.dumps(dataset_card(), indent=2),
        encoding="utf-8",
    )
