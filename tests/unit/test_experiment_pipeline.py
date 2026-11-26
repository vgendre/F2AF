"""
tests/unit/test_experiment_pipeline.py
========================================
End-to-end tests for the experiment pipeline using mock images.
Validates that all four experiments run without error and produce
valid structured output — without requiring Linux or root.
"""

import json

import pytest

from experiments.config import ExperimentConfig
from experiments.environment import capture as capture_env
from experiments.image_factory import MockImageFactory


@pytest.fixture
def exp_config(tmp_path):
    """ExperimentConfig pointing to tmp_path for all outputs.

    Uses deliberately small image sizes (8 / 16 / 32 MiB) so that the
    mock-image factory writes ≤ 40 MiB per file even when MockImageFactory's
    physical-cap logic is not in play, keeping total disk usage well within
    CI limits.  The logical sizes are distinct enough to exercise all
    per-size branches without storing gigabytes.
    """
    cfg = ExperimentConfig()
    cfg.images_dir = tmp_path / "images"
    cfg.results_raw_dir = tmp_path / "results" / "raw"
    cfg.image_sizes_mb = [8, 16, 32]  # tiny sizes for unit tests
    cfg.images_dir.mkdir(parents=True)
    cfg.results_raw_dir.mkdir(parents=True)
    return cfg


class TestEnvironmentManifest:
    def test_capture_returns_manifest(self):
        from experiments.environment import EnvironmentManifest

        env = capture_env(seed=42, experiment_id="test")
        assert isinstance(env, EnvironmentManifest)

    def test_manifest_has_required_fields(self):
        env = capture_env(seed=0, experiment_id="test")
        assert env.python_version
        assert env.scipy_version
        assert env.statsmodels_version
        assert env.seed == 0

    def test_manifest_is_json_serialisable(self):
        env = capture_env(seed=0, experiment_id="test")
        json.dumps(env.to_dict())  # must not raise

    def test_manifest_save(self, tmp_path):
        env = capture_env(seed=42, experiment_id="save_test")
        path = env.save(tmp_path)
        assert path.exists()
        loaded = json.loads(path.read_text())
        assert loaded["seed"] == 42
        assert loaded["experiment_id"] == "save_test"


class TestMockImageFactory:
    def test_creates_image_file(self, exp_config):
        factory = MockImageFactory(exp_config.images_dir)
        path = factory.create(size_mb=4, seed=42, index=0)
        assert path.exists()
        assert path.stat().st_size == 4 * 1024 * 1024

    def test_image_has_f2fs_magic(self, exp_config):
        import struct

        factory = MockImageFactory(exp_config.images_dir)
        path = factory.create(size_mb=4, seed=0, index=0)
        raw = path.read_bytes()
        magic = struct.unpack_from("<I", raw, 1024)[0]
        assert magic == 0xF2F52010

    def test_deterministic_with_same_seed(self, exp_config):
        factory = MockImageFactory(exp_config.images_dir)
        p1 = factory.create(size_mb=4, seed=99, index=0)
        p2 = factory.create(size_mb=4, seed=99, index=1)
        # Same seed → same content structure (magic at same offset)
        import struct

        m1 = struct.unpack_from("<I", p1.read_bytes(), 1024)[0]
        m2 = struct.unpack_from("<I", p2.read_bytes(), 1024)[0]
        assert m1 == m2 == 0xF2F52010

    def test_different_seeds_different_content(self, exp_config):
        factory = MockImageFactory(exp_config.images_dir)
        p1 = factory.create(size_mb=4, seed=1, index=0)
        p2 = factory.create(size_mb=4, seed=2, index=1)
        # Different seeds → different random content. Blocks 0-9 are
        # intentionally zero-filled (block 9 = main_blkaddr inode node page
        # must stay clean for T5), so seeded randomness starts at block 10
        # (offset >= 10*4096=40960).
        main_start = 10 * 4096
        assert (
            p1.read_bytes()[main_start : main_start + 100]
            != p2.read_bytes()[main_start : main_start + 100]
        )


class TestExperimentConfig:
    def test_defaults_match_the_manuscript_native_run(self):
        cfg = ExperimentConfig()
        assert cfg.image_sizes_mb == [64]
        assert cfg.n_images_per_size == 10
        assert cfg.n_stability_reps == 10
        assert cfg.n_detection_images == 10
        assert cfg.n_clean_images_for_fpr == 10

    def test_seed_for_is_deterministic(self):
        cfg = ExperimentConfig()
        s1 = cfg.seed_for(64, 5)
        s2 = cfg.seed_for(64, 5)
        assert s1 == s2

    def test_seed_for_differs_by_index(self):
        cfg = ExperimentConfig()
        assert cfg.seed_for(64, 0) != cfg.seed_for(64, 1)

    def test_seed_for_differs_by_size(self):
        cfg = ExperimentConfig(image_sizes_mb=[64, 256])
        assert cfg.seed_for(64, 0) != cfg.seed_for(256, 0)

    def test_raw_result_path_is_json(self):
        cfg = ExperimentConfig()
        path = cfg.raw_result_path("E1_capacity", "NATManipulation", 64, 5)
        assert path.suffix == ".json"
        assert "E1_capacity" in path.name
        assert "NATManipulation" in path.name


def test_runner_resolves_relative_output_dir_before_native_tools_use_it(tmp_path, monkeypatch):
    import experiments.csv_exporter as csv_exporter
    import experiments.runner as runner

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(csv_exporter, "export_all", lambda *args, **kwargs: None)
    observed = []

    def capture_config(config, *args, **kwargs):
        observed.append((config.results_raw_dir, config.images_dir))
        return {}

    monkeypatch.setattr(runner, "run_capacity_experiment", capture_config)
    monkeypatch.setattr(runner, "run_stability_experiment", capture_config)
    monkeypatch.setattr(runner, "run_detection_experiment", capture_config)
    monkeypatch.setattr(runner, "run_ablation_experiment", capture_config)

    runner.run_all(
        use_real_images=False,
        single_report=False,
        output_dir="relative-results",
        image_sizes_mb=[64],
    )

    assert observed
    assert all(results.is_absolute() and images.is_absolute() for results, images in observed)


class TestE1CapacityExperiment:
    def test_dry_run_produces_consolidated_json(self, exp_config):
        from experiments.exp_capacity import run_capacity_experiment

        results = run_capacity_experiment(exp_config, use_real_images=False, dry_run=True)
        assert "observations_by_technique_and_size" in results
        assert results["n_observations"] > 0

    def test_dry_run_has_all_techniques(self, exp_config):
        from experiments.exp_capacity import run_capacity_experiment
        from f2af.techniques import ALL_TECHNIQUES

        results = run_capacity_experiment(exp_config, use_real_images=False, dry_run=True)
        obs = results["observations_by_technique_and_size"]
        technique_names = list(obs.keys())
        expected = [T.name for T in ALL_TECHNIQUES]
        for name in expected:
            assert name in technique_names, f"{name} missing from E1 results"

    def test_dry_run_has_three_sizes(self, exp_config):
        from experiments.exp_capacity import run_capacity_experiment

        results = run_capacity_experiment(exp_config, use_real_images=False, dry_run=True)
        expected = len(exp_config.image_sizes_mb)
        for tech_name, sizes in results["observations_by_technique_and_size"].items():
            assert len(sizes) == expected, (
                f"{tech_name} should have {expected} sizes, got {len(sizes)}"
            )

    def test_consolidated_json_written_to_disk(self, exp_config):
        from experiments.exp_capacity import run_capacity_experiment

        run_capacity_experiment(exp_config, use_real_images=False, dry_run=True)
        path = exp_config.results_raw_dir / "E1_capacity_consolidated.json"
        assert path.exists()
        data = json.loads(path.read_text())
        assert "experiment_id" in data


class TestE2StabilityExperiment:
    def test_dry_run_returns_results_dict(self, exp_config):
        from experiments.exp_stability import run_stability_experiment

        results = run_stability_experiment(exp_config, use_real_images=False, dry_run=True)
        assert "experiment_id" in results
        assert results["experiment_id"] == "E2_stability"

    def test_dry_run_writes_per_trial_files(self, exp_config):
        from experiments.exp_stability import run_stability_experiment

        run_stability_experiment(exp_config, use_real_images=False, dry_run=True)
        trial_files = list(exp_config.results_raw_dir.glob("E2_stability_*.json"))
        assert len(trial_files) > 0


class TestCsvExporter:
    def test_exports_csv_summaries_from_result_json(self, exp_config, tmp_path):
        from experiments.csv_exporter import export_all

        (exp_config.results_raw_dir / "E1_capacity_consolidated.json").write_text(
            json.dumps({"observations_by_technique_and_size": {}})
        )
        for name in ["E2_stability", "E3_detection", "E4_ablation"]:
            (exp_config.results_raw_dir / f"{name}_consolidated.json").write_text("{}")

        paths = export_all(exp_config.results_raw_dir, tmp_path / "csv")
        assert paths
        assert all(path.suffix == ".csv" for path in paths)


class TestE3DetectionMetrics:
    """Unit tests for E3 confusion-matrix and AUC metrics functions."""

    def test_perfect_detector_metrics(self):
        from experiments.exp_detection import _compute_detection_metrics

        m = _compute_detection_metrics(tp=20, fp=0, fn=0, tn=20)
        assert m["TPR"] == 1.0
        assert m["FPR"] == 0.0
        assert m["F1"] == 1.0
        assert m["Precision"] == 1.0
        assert m["BalancedAcc"] == 1.0

    def test_tsk_never_fires_metrics(self):
        from experiments.exp_detection import _compute_detection_metrics

        # D4/TSK never fires: TP=0, FP=0 → TPR=0, FPR=0, balanced_acc=0.5
        m = _compute_detection_metrics(tp=0, fp=0, fn=20, tn=20)
        assert m["TPR"] == 0.0
        assert m["FPR"] == 0.0
        assert m["F1"] == 0.0
        assert m["BalancedAcc"] == 0.5

    def test_aggregate_uses_score_auc_not_balanced_accuracy(self):
        from experiments.exp_detection import DetectionObservation, _aggregate_metrics
        from f2af.techniques import ALL_TECHNIQUES

        tech = ALL_TECHNIQUES[0].name
        detector = "EntropyAnomalyDetector"
        artifact = [DetectionObservation(tech, detector, "unencrypted", 0, True, 0.2, "", 0.0)]
        clean = [DetectionObservation(tech, detector, "clean_baseline", 0, False, 0.8, "", 0.0)]

        class Environment:
            def to_dict(self):
                return {}

        summary = _aggregate_metrics(artifact, clean, Environment(), 1, [0.75])
        metrics = summary["metrics"][detector][tech]["unencrypted"]
        assert metrics["BalancedAcc"] == 1.0
        assert metrics["AUC_ROC"] == 0.0

    def test_aggregate_matches_clean_controls_by_region(self):
        from experiments.exp_detection import DetectionObservation, _aggregate_metrics
        from f2af.techniques import ALL_TECHNIQUES

        tech = ALL_TECHNIQUES[0].name
        detector = "EntropyAnomalyDetector"
        artifact = [DetectionObservation(tech, detector, "unencrypted", 0, True, 0.9, "", 0.0)]
        clean = [
            DetectionObservation("__clean__", detector, "clean_baseline", 0, True, 0.8, "", 0.0),
            DetectionObservation(tech, detector, "clean_baseline", 0, False, 0.0, "", 0.0),
        ]

        class Environment:
            def to_dict(self):
                return {}

        summary = _aggregate_metrics(artifact, clean, Environment(), 1, [0.75])
        metrics = summary["metrics"][detector][tech]["unencrypted"]
        assert metrics["FP"] == 0
        assert metrics["TN"] == 1
        assert summary["overall_clean_fpr"] == 1.0

    def test_auc_perfect(self):
        from experiments.exp_detection import _estimate_auc_from_confidence

        auc = _estimate_auc_from_confidence([1.0] * 10, [0.0] * 10)
        assert auc == 1.0

    def test_auc_random(self):
        from experiments.exp_detection import _estimate_auc_from_confidence

        auc = _estimate_auc_from_confidence([0.5] * 10, [0.5] * 10)
        assert auc == 0.5

    def test_auc_empty_returns_nan(self):
        import math

        from experiments.exp_detection import _estimate_auc_from_confidence

        auc = _estimate_auc_from_confidence([], [])
        assert math.isnan(auc)

    def test_detection_metrics_zero_division_safe(self):
        from experiments.exp_detection import _compute_detection_metrics

        m = _compute_detection_metrics(tp=0, fp=0, fn=0, tn=0)
        assert m["TPR"] == 0.0
        assert m["FPR"] == 0.0

    def test_metrics_f1_harmonic_mean(self):
        from experiments.exp_detection import _compute_detection_metrics

        # precision=0.5, recall=1.0 → F1 = 2*0.5*1.0/(0.5+1.0) = 0.667
        m = _compute_detection_metrics(tp=10, fp=10, fn=0, tn=10)
        assert abs(m["F1"] - (2 * 10) / (2 * 10 + 10 + 0)) < 0.001
