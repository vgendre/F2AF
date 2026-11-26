"""Existing E1/E3 protocols on disposable populated native file images."""

import gzip
import json
import shutil

import pytest

from experiments import exp_capacity, exp_detection
from experiments.config import ExperimentConfig
from f2af.techniques import NATManipulation

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("mkfs.f2fs", "sload.f2fs", "fsck.f2fs")),
    reason="Native image validation requires f2fs-tools",
)


def config(tmp_path):
    return ExperimentConfig(
        images_dir=tmp_path / "images",
        results_raw_dir=tmp_path / "results",
        storage_backend="loopback",
        image_sizes_mb=[64],
        n_images_per_size=1,
        n_detection_images=1,
        n_clean_images_for_fpr=1,
    )


def test_e1_native_mutations_are_bounded_and_exactly_restored(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    monkeypatch.setattr(exp_capacity, "ALL_TECHNIQUES", [NATManipulation])
    result = exp_capacity.run_capacity_experiment(cfg, use_real_images=True)
    assert not result["failures"]
    paths = list(cfg.results_raw_dir.glob("E1_capacity_NATManipulation*.json"))
    assert len(paths) == 4
    for path in paths:
        row = json.loads(path.read_text())
        assert row["write_success"], row
        assert row["unplanned_changed_bytes"] == 0
        assert row["integrity_verified"] is True
        assert row["restoration_verified"] is True
        archive = row["mutation"]["full_record_gzip"]
        with gzip.open(archive, "rt") as record_file:
            record = json.load(record_file)
        assert record["status"] == "committed"
        assert record["pre_sha256"] == row["image_sha256"]
    assert not list(cfg.images_dir.glob("*.img"))
    assert not list(cfg.images_dir.glob("*.f2af-*.json"))


def test_e3_native_ground_truth_retains_transaction_and_source_hashes(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    monkeypatch.setattr(exp_detection, "ALL_TECHNIQUES", [NATManipulation])
    monkeypatch.setattr(exp_detection, "PAYLOAD_TYPES", ["unencrypted"])
    monkeypatch.setattr(exp_detection, "E3_FILL_RATIOS", [0.75])
    result = exp_detection.run_detection_experiment(cfg)
    artifact = next(c for c in result["case_records"] if c["technique"] != "__clean__")
    assert len(result["boundary_cases"]["cases"]) == 7
    boundary = {c["scenario"]: c for c in result["boundary_cases"]["cases"]}
    assert all(c["status"] == "completed" for c in boundary.values()), boundary
    assert all(c["unplanned_changed_bytes"] == 0 for c in boundary.values())
    assert boundary["coherent_timestamp"]["structural_status"] == "consistent_within_scope"
    assert boundary["invalid_nanoseconds"]["structural_status"] == "inconsistent"
    assert boundary["truncated_acquisition"]["decision"] == "INCONCLUSIVE"
    assert boundary["benign_residual"]["structural_status"] == "consistent_within_scope"
    assert boundary["benign_residual"]["carrier_indicator_present"] is True
    assert artifact["status"] == "scanned", artifact
    assert artifact["readback_verified_after_reopen"] is True
    assert artifact["containment_verified"] is True
    assert artifact["unplanned_changed_bytes"] == 0
    assert artifact["payload_sha256"] == artifact["recovered_sha256"]
    assert artifact["image_provenance"]["ground_truth"]["files"]
    assert artifact["image_provenance"]["baseline_fsck"]["valid"]
    assert artifact["mutation"]["segments"]
    with gzip.open(artifact["mutation"]["full_record_gzip"], "rt") as source:
        record = json.load(source)
    assert record["pre_sha256"] == artifact["pre_sha256"]
    assert record["post_sha256"] == artifact["post_sha256"]
    assert not list(cfg.images_dir.glob("*.img"))
    assert not list(cfg.images_dir.glob("*.f2af-*.json"))
