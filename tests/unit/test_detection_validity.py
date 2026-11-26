"""Regression tests for E3 sampling units, scan scope, and recorded evidence."""

from types import SimpleNamespace

import pytest

from experiments import exp_detection as e3
from f2af.analysis.detector import ScanStatus

TECH = e3.ALL_TECHNIQUES[0].name
DET = e3.DETECTORS[0]
ENV = SimpleNamespace(to_dict=lambda: {})


def observation(tech=TECH, pt="unencrypted", index=0, flag=False, fill=0.75, **kwargs):
    return e3.DetectionObservation(tech, DET, pt, index, flag, 0.4, "", 0.0, fill, **kwargs)


def test_unvalidated_weighted_scores_are_not_detection_probabilities():
    m = e3._compute_detection_metrics(1, 0, 1, 1)
    assert m["RiskScore"] is None
    assert m["DetectionProb"] is None
    assert "not calibrated" in m["probability_note"]


def test_duplicate_controls_count_once_and_cell_ci_uses_image_n():
    artifact = [observation(index=i, flag=True) for i in range(2)]
    clean = [observation(pt="clean_baseline", index=i) for i in range(2)] * 8
    s = e3._aggregate_metrics(artifact, clean, ENV, 2, [0.75])
    m = s["metrics"][DET][TECH]["unencrypted"]
    assert m["n_clean"] == 2
    assert m["n_artifact"] == 2
    assert m["FPR_ci_upper"] > 0.5
    assert m["TPR_ci_lower"] < 0.5
    assert m["clean_controls_reused"] is True


def test_detector_fpr_summary_uses_unique_whole_image_controls():
    artifact = [
        observation(flag=True, pt=pt, fill=fill) for pt in e3.PAYLOAD_TYPES for fill in [0.25, 0.75]
    ]
    # Targeted control false alarms differ from whole-image false alarms.
    clean = [
        observation(pt="clean_baseline"),
        observation(tech="__clean__", pt="clean_baseline", flag=True),
    ]
    s = e3._aggregate_metrics(artifact, clean, ENV, 1, [0.25, 0.75])
    assert s["detector_summary"][DET]["whole_image_FPR"] == 1.0
    assert s["detector_summary"][DET]["n_unique_clean_images"] == 1
    assert s["threshold_recommendations"][DET]["n_clean"] == 1
    assert s["sampling"]["pooled_independent_artifact_n"] is None


def test_conflicting_duplicate_predictions_cannot_be_silently_counted():
    clean = [observation(pt="clean_baseline"), observation(pt="clean_baseline", flag=True)]
    with pytest.raises(ValueError, match="Conflicting"):
        e3._aggregate_metrics([observation()], clean, ENV, 1, [0.75])


def result(region, anomalous=False, status=ScanStatus.CLEAN):
    return SimpleNamespace(
        target_region=region,
        is_anomalous=anomalous,
        confidence=0.9 if anomalous else 0.0,
        evidence=region,
        status=status,
        payload_type_detected="unknown",
    )


def test_artifact_scan_and_targeted_decisions_are_both_preserved(monkeypatch, tmp_path):
    class Detector:
        name = DET

        def __init__(self, img):
            pass

        def scan_all(self):
            return [result("NAT_null_entries"), result("unrelated", True, ScanStatus.ANOMALOUS)]

    monkeypatch.setattr(e3, "ALL_DETECTOR_CLASSES", [Detector])
    observations = []
    e3._run_detectors_on_image(None, tmp_path / "image", TECH, "unencrypted", 0, observations)
    by_scope = {o.scoring_scope: o for o in observations}
    assert by_scope["targeted_carrier"].is_anomalous is False
    assert by_scope["whole_image"].is_anomalous is True


def test_negative_scan_with_unexamined_regions_is_inconclusive(monkeypatch, tmp_path):
    class Detector:
        name = DET

        def __init__(self, img):
            pass

        def scan_all(self):
            return [result("NAT_null_entries"), result("NAT_slack", status=ScanStatus.INCONCLUSIVE)]

    monkeypatch.setattr(e3, "ALL_DETECTOR_CLASSES", [Detector])
    observations = []
    e3._run_detectors_on_image(None, tmp_path / "image", TECH, "unencrypted", 0, observations)
    assert all(o.is_anomalous == "SKIP" for o in observations)
    assert all(o.inconclusive_regions == 1 for o in observations)


@pytest.fixture
def small_e3(tmp_path, monkeypatch):
    import hashlib

    from experiments.config import ExperimentConfig

    cfg = ExperimentConfig(
        images_dir=tmp_path / "images",
        results_raw_dir=tmp_path / "results",
        storage_backend="mock",
        n_detection_images=1,
        n_clean_images_for_fpr=1,
    )
    cfg.images_dir.mkdir()

    class Image:
        def __init__(self, path, writable=False, **kwargs):
            self.path, self.writable, self.flags = path, writable, kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        @property
        def sha256(self):
            return hashlib.sha256(self.path.read_bytes()).hexdigest()

    class Factory:
        BACKEND = "mock"

        def create(self, **kwargs):
            path = cfg.images_dir / "image.img"
            path.write_bytes(b"baseline")
            return path

    class Technique:
        name = TECH
        region = "NAT"

        def __init__(self, image, **kwargs):
            self.img = image

        def capacity(self):
            return 104

        def write(self, data):
            assert self.img.flags["lab_copy"] and self.img.flags["allow_structural_change"]
            self.img.path.write_bytes(data)
            return len(data)

        def read(self):
            return self.img.path.read_bytes()

    monkeypatch.setattr(e3, "F2FSImage", Image)
    monkeypatch.setattr(e3, "ALL_TECHNIQUES", [Technique])
    monkeypatch.setattr(e3, "E3_FILL_RATIOS", [0.75])
    monkeypatch.setattr(e3, "PAYLOAD_TYPES", ["unencrypted"])
    monkeypatch.setattr(e3, "ALL_DETECTOR_CLASSES", [])
    monkeypatch.setattr(e3, "DETECTORS", [])
    monkeypatch.setattr(e3, "select_factory", lambda *a, **kw: Factory())
    if hasattr(e3, "make_technique"):
        monkeypatch.setattr(e3, "make_technique", lambda image, cls, seed=0: cls(image, seed=seed))
    return cfg, Technique


def test_case_records_actual_reopened_readback_hash_and_framing(small_e3):
    import hashlib

    cfg, _ = small_e3
    summary = e3.run_detection_experiment(cfg)
    case = next(c for c in summary["case_records"] if c["technique"] != "__clean__")
    assert case["status"] == "scanned"
    assert case["payload_bytes_requested"] == 75
    assert case["framed_bytes"] == 79
    assert (
        case["payload_sha256"]
        == hashlib.sha256(e3._make_plaintext_payload(75, cfg.seed_base)).hexdigest()
    )
    assert case["recovered_sha256"] == case["payload_sha256"]
    assert case["readback_verified_after_reopen"] is True
    assert not list(cfg.images_dir.iterdir())


def test_nonpersistent_write_cannot_become_positive_ground_truth(small_e3, monkeypatch):
    cfg, Technique = small_e3

    class Nonpersistent(Technique):
        def write(self, data):
            self.data = data
            return len(data)

        def read(self):
            return getattr(self, "data", b"")

    monkeypatch.setattr(e3, "ALL_TECHNIQUES", [Nonpersistent])
    summary = e3.run_detection_experiment(cfg)
    case = next(c for c in summary["case_records"] if c["technique"] != "__clean__")
    assert case["status"] != "scanned"
    assert case["readback_verified_after_reopen"] is False
    assert summary["artifact_observations"] == []


def test_mock_e3_boundary_conditions_are_unavailable_without_native_truth(small_e3):
    cfg, _ = small_e3
    summary = e3.run_detection_experiment(cfg)
    cases = summary["boundary_cases"]["cases"]
    assert len(cases) == 7
    assert all(c["status"] == "unavailable" for c in cases)
    assert all(c.get("report") is None for c in cases)
