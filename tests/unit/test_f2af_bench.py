"""F2AF-Bench scenario and scoring contract tests."""

from experiments.config import ExperimentConfig
from experiments.exp_dataset import PAYLOAD_TYPES, DatasetRecord, generate_dataset_batched
from f2af.benchmark.scenarios import (
    REGIONS,
    SCENARIOS,
    expected_detector_scope,
    label_regions_for,
    scenario_design_summary,
)
from f2af.benchmark.scoring import score_predictions


def test_scenario_catalog_covers_s0_to_s6_and_type_models():
    ids = [s.scenario_id for s in SCENARIOS]

    assert ids == [
        "S0_clean_baseline",
        "S1_benign_heavy_workload",
        "S2_single_technique_tamper",
        "S3_encrypted_payload_case",
        "S4_sparse_evasion_case",
        "S5_realistic_workload_tamper",
        "S6_multi_technique_attacker",
    ]
    assert any(s.scenario_type == "type1_single_technique" for s in SCENARIOS)
    assert any(s.scenario_type == "type2_multi_technique" for s in SCENARIOS)
    assert any(s.scenario_type == "type3_multi_scenario" for s in SCENARIOS)


def test_region_labels_support_single_and_multi_technique_records():
    single = label_regions_for(["NAT Manipulation"])
    multi = label_regions_for(["nat", "sit", "Checkpoint Abuse"])

    assert tuple(single) == REGIONS
    assert sum(single.values()) == 1
    assert single["nat"] == 1
    assert sum(multi.values()) == 3
    assert multi["nat"] == 1
    assert multi["sit"] == 1
    assert multi["checkpoint"] == 1


def test_expected_detector_scope_is_region_aware():
    scope = expected_detector_scope(["segment", "nat"])

    assert scope["D2_structural"] == ["nat", "segment"]
    assert scope["D1_entropy"] == ["nat"]
    assert scope["D3_markov"] == ["nat"]


def test_score_predictions_reports_image_and_region_metrics():
    manifest = {
        "records": [
            {
                "record_id": "clean",
                "scenario_id": "S0_clean_baseline",
                "label_image": 0,
                "label_regions": dict.fromkeys(REGIONS, 0),
            },
            {
                "record_id": "multi",
                "scenario_id": "S6_multi_technique_attacker",
                "label_image": 1,
                "label_regions": {
                    "nat": 1,
                    "checkpoint": 0,
                    "sit": 1,
                    "orphan": 0,
                    "node_page": 0,
                    "segment": 0,
                },
            },
        ]
    }
    predictions = [
        {
            "record_id": "clean",
            "predicted_image_label": 0,
            "predicted_regions": dict.fromkeys(REGIONS, False),
            "status": "complete",
        },
        {
            "record_id": "multi",
            "predicted_image_label": 1,
            "predicted_regions": {
                "nat": True,
                "checkpoint": False,
                "sit": False,
                "orphan": False,
                "node_page": False,
                "segment": False,
            },
            "status": "complete",
        },
    ]

    scored = score_predictions(manifest, predictions)

    assert scored["image_level"]["TP"] == 1
    assert scored["image_level"]["TN"] == 1
    assert scored["region_level"]["TP"] == 1
    assert scored["region_level"]["FN"] == 1
    assert scored["multi_region"]["n_records"] == 1
    assert scored["multi_region"]["complete_detection_rate"] == 0.0
    assert scored["multi_region"]["partial_detection_rate"] == 1.0


def test_multi_region_rates_exclude_successful_single_region_predictions():
    manifest = {
        "records": [
            {"record_id": "single", "label_image": 1, "label_regions": {"nat": 1}},
            {"record_id": "multi", "label_image": 1, "label_regions": {"nat": 1, "sit": 1}},
        ]
    }
    predictions = [
        {
            "record_id": "single",
            "predicted_image_label": 1,
            "predicted_regions": {"nat": True},
            "status": "complete",
        },
        {
            "record_id": "multi",
            "predicted_image_label": 1,
            "predicted_regions": {"nat": True, "sit": True},
            "status": "complete",
        },
    ]

    scored = score_predictions(manifest, predictions)

    assert scored["multi_region"] == {
        "n_records": 1,
        "complete_detection_rate": 1.0,
        "partial_detection_rate": 1.0,
    }
    assert scored["image_level"]["TP"] == 2


def test_single_region_detection_cannot_hide_a_multi_region_miss():
    manifest = {
        "records": [
            {"record_id": "single", "label_image": 1, "label_regions": {"nat": 1}},
            {"record_id": "multi", "label_image": 1, "label_regions": {"nat": 1, "sit": 1}},
        ]
    }
    predictions = [
        {
            "record_id": "single",
            "predicted_image_label": 1,
            "predicted_regions": {"nat": True},
            "status": "complete",
        },
        {
            "record_id": "multi",
            "predicted_image_label": 0,
            "predicted_regions": {},
            "status": "complete",
        },
    ]

    assert score_predictions(manifest, predictions)["multi_region"] == {
        "n_records": 1,
        "complete_detection_rate": 0.0,
        "partial_detection_rate": 0.0,
    }


def test_dataset_record_has_benchmark_ground_truth_defaults():
    rec = DatasetRecord(
        record_id=1,
        split="clean",
        label=0,
        technique=None,
        payload_type=None,
        payload_size_bytes=0,
        image_size_mb=64,
        image_index=0,
        seed=42,
        sha256_clean="0" * 64,
        sha256_tampered=None,
        capacity_bytes=0,
        write_success=False,
        fidelity=1.0,
        image_path="",
        populated=False,
    ).to_dict()

    assert rec["scenario_id"] == "S0_clean_baseline"
    assert rec["label_image"] == 0
    assert rec["label_regions"] == dict.fromkeys(REGIONS, 0)
    assert rec["expected_detector_scope"] == expected_detector_scope([])


def test_batched_manifest_contains_f2af_bench_fields(tmp_path):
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

    assert manifest["benchmark_name"] == "F2AF-Bench"
    assert manifest["benchmark_design"] == scenario_design_summary()
    assert manifest["n_clean"] == 1
    assert manifest["n_tampered"] == 6 * len(PAYLOAD_TYPES)
    record = manifest["records"][0]
    for field in [
        "scenario_type",
        "scenario_id",
        "label_image",
        "label_regions",
        "expected_detector_scope",
        "workload_ground_truth",
        "provenance",
    ]:
        assert field in record


def test_populated_batched_manifest_does_not_collapse_to_s5(tmp_path, monkeypatch):
    cfg = ExperimentConfig(
        image_sizes_mb=[64],
        n_images_per_size=1,
        images_dir=tmp_path / "source_images",
    )
    out_dir = tmp_path / "dataset"
    monkeypatch.setattr("experiments.exp_dataset._populate_image_linux", lambda _img, _mnt: True)

    manifest = generate_dataset_batched(
        cfg,
        dry_run=False,
        use_real=False,
        out_dir=out_dir,
        force_recreate=True,
        keep_images=False,
    )

    assert manifest["scenario_ids"] == [
        "S1_benign_heavy_workload",
        "S2_single_technique_tamper",
        "S3_encrypted_payload_case",
        "S4_sparse_evasion_case",
        "S5_realistic_workload_tamper",
    ]
    assert "S2_single_technique_tamper" in {r["scenario_id"] for r in manifest["records"]}
    assert "S4_sparse_evasion_case" in {r["scenario_id"] for r in manifest["records"]}
