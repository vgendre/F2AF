"""Dataset-design contract tests (T1-T6 only)."""

from experiments.config import ExperimentConfig
from experiments.exp_dataset import (
    DATASET_SCHEMA_VERSION,
    PAYLOAD_TYPES,
    DatasetRecord,
    dataset_design_summary,
    generate_dataset_batched,
    technique_names,
)
from f2af.techniques import ALL_TECHNIQUES


def test_design_summary_is_six_technique():
    cfg = ExperimentConfig(image_sizes_mb=[64], n_images_per_size=2)
    design = dataset_design_summary(cfg)

    assert design["schema_version"] == DATASET_SCHEMA_VERSION
    assert design["technique_count"] == 6
    assert design["techniques"] == technique_names()
    assert design["techniques"][:6] == [t.__name__ for t in ALL_TECHNIQUES[:6]]
    assert design["payload_type_count"] == len(PAYLOAD_TYPES)
    assert design["n_clean_expected"] == 2
    assert design["n_tampered_attempts_expected"] == 2 * 6 * len(PAYLOAD_TYPES)
    assert design["n_records_expected"] == 2 + 2 * 6 * len(PAYLOAD_TYPES)


def test_dataset_record_serializes():
    rec = DatasetRecord(
        record_id=1,
        split="tampered",
        label=1,
        technique="NAT Manipulation",
        payload_type="raw_32b",
        payload_size_bytes=32,
        image_size_mb=64,
        image_index=0,
        seed=42,
        sha256_clean="0" * 64,
        sha256_tampered="a" * 64,
        capacity_bytes=116532,
        write_success=True,
        fidelity=1.0,
        image_path="",
        populated=False,
        requires_population=False,
        population_available=False,
        skip_reason=None,
    ).to_dict()

    assert rec["write_success"] is True
    assert rec["technique"] == "NAT Manipulation"
    assert rec["requires_population"] is False


def test_batched_dataset_can_discard_intermediate_images(tmp_path):
    cfg = ExperimentConfig(
        image_sizes_mb=[64],
        n_images_per_size=1,
        images_dir=tmp_path / "source_images",
    )
    out_dir = tmp_path / "dataset"

    manifest = generate_dataset_batched(
        cfg,
        dry_run=False,
        use_real=False,
        out_dir=out_dir,
        force_recreate=True,
        keep_images=False,
    )

    assert manifest["batched"] is True
    assert manifest["keep_images"] is False
    assert manifest["n_clean"] == 1
    assert manifest["n_tampered"] == 6 * len(PAYLOAD_TYPES)
    assert manifest["n_records"] == 1 + 6 * len(PAYLOAD_TYPES)
    assert (out_dir / "dataset_manifest.json").exists()
    assert not list((out_dir / "clean").glob("*.img"))
    assert not list((out_dir / "tampered").glob("*.img"))
