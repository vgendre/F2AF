"""Regression checks for measured experiment conditions and honest denominators."""

import hashlib
import subprocess
from types import SimpleNamespace

import pytest

from experiments import exp_ablation as ablation
from experiments import exp_capacity as capacity
from experiments import exp_stability as stability
from experiments.config import ExperimentConfig


class FileImage:
    def __init__(self, path, **kwargs):
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    @property
    def sha256(self):
        return hashlib.sha256(self.path.read_bytes()).hexdigest()


class FileTechnique:
    name = "file-technique"
    region = "test"

    def __init__(self, image, **kwargs):
        self.path = image.path

    def capacity(self):
        return 100

    def write(self, data):
        assert self.path.read_bytes() == b"clean", "trial contaminated by earlier write"
        self.path.write_bytes(data)
        return len(data) + 4

    def read(self):
        return self.path.read_bytes()


@pytest.fixture
def setup_experiment(tmp_path, monkeypatch):
    config = ExperimentConfig(
        images_dir=tmp_path / "images",
        results_raw_dir=tmp_path / "results",
        image_sizes_mb=[64],
        n_images_per_size=1,
        n_detection_images=1,
        n_stability_reps=1,
        ablation_payload_sizes_bytes=[8, 64, 128],
        stability_events=["fsck_f2fs"],
    )

    class Factory:
        def __init__(self, *args):
            config.images_dir.mkdir(exist_ok=True)

        def create(self, *args, **kwargs):
            path = config.images_dir / "image.img"
            path.write_bytes(b"clean")
            return path

    for mod in (ablation, stability, capacity):
        monkeypatch.setattr(mod, "F2FSImage", FileImage)
        monkeypatch.setattr(mod, "ALL_TECHNIQUES", [FileTechnique])
        monkeypatch.setattr(mod, "make_technique", lambda img, cls, seed=0: cls(img, seed=seed))
    monkeypatch.setattr(ablation, "select_factory", lambda *a, **kw: Factory())
    monkeypatch.setattr(stability, "MockImageFactory", Factory)
    monkeypatch.setattr(stability, "RealImageFactory", Factory)
    monkeypatch.setattr(capacity, "MockImageFactory", Factory)
    return config


def test_payload_size_writes_requested_bytes_and_records_overflow(setup_experiment):
    rows = ablation._ablation_payload_size(setup_experiment, False)[FileTechnique.name]
    for size in (8, 64):
        obs = rows[str(size)]["observations"][0]
        assert obs["requested_payload_bytes"] == size
        assert obs["framed_bytes"] == size + 4
        assert obs["write_success"] is True
        assert obs["recovered_bytes"] == size
    assert rows["128"]["observations"][0]["status"] == "insufficient_capacity"
    assert rows["128"]["n_successful"] == 0


def test_occupancy_without_verified_manipulation_has_no_observations(setup_experiment):
    rows = ablation._ablation_fill_level(setup_experiment, False)[FileTechnique.name]
    for cell in rows.values():
        assert cell["status"] == "unavailable"
        assert cell["capacities"] == []
        assert cell["mean"] is None


def test_failed_native_fsck_cannot_count_payload_survival(setup_experiment, monkeypatch):
    monkeypatch.setattr(
        stability.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 8, "invalid image", ""),
    )
    obs = stability._run_single_stability_trial(
        FileTechnique, "fsck_f2fs", 0, 42, b"probe", "sha", setup_experiment, True
    )
    assert obs.survived == stability.SKIP
    assert obs.recovery_rate == stability.SKIP
    assert obs.event_executed is True
    assert obs.event_returncode == 8
    assert obs.event_status == "failed"


def test_mock_fsck_is_unavailable_without_native_execution(setup_experiment, monkeypatch):
    monkeypatch.setattr(
        stability.subprocess, "run", lambda *a, **kw: pytest.fail("native fsck on mock")
    )
    obs = stability._run_single_stability_trial(
        FileTechnique, "fsck_f2fs", 0, 42, b"probe", "sha", setup_experiment, False
    )
    assert obs.survived == stability.SKIP
    assert obs.event_executed is False


def test_single_stability_observation_has_no_mean_ci(setup_experiment, monkeypatch):
    monkeypatch.setattr(
        stability.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", "")
    )
    result = stability.run_stability_experiment(setup_experiment, True)
    cell = result["results"][FileTechnique.name]["fsck_f2fs"]
    assert cell["trials"] == 1
    assert cell["ci_lower"] is None and cell["ci_upper"] is None
    assert cell["full_recovery_ci_lower"] < cell["full_recovery_ci_upper"]


def test_e1_isolates_fills_and_does_not_claim_region_integrity(setup_experiment):
    result = capacity.run_capacity_experiment(setup_experiment, False)
    assert result["n_observations"] == 4
    rows = list(setup_experiment.results_raw_dir.glob("E1_capacity_FileTechnique*.json"))
    import json

    observations = [json.loads(path.read_text()) for path in rows]
    assert all(row["write_success"] for row in observations)
    assert all(row["integrity_verified"] is False for row in observations)
    assert all(row["error"] is None for row in observations)
    assert result["observations_by_technique_and_size"][FileTechnique.name]["64"]["n_images"] == 1


def test_encryption_cells_keep_failures_and_equal_encoded_lengths(setup_experiment, monkeypatch):
    class Scan:
        def __init__(self, img):
            pass

        def scan_all(self):
            return [SimpleNamespace(is_anomalous=False)]

    monkeypatch.setattr(ablation, "EntropyAnomalyDetector", Scan)
    monkeypatch.setattr(ablation, "F2FSStructuralConsistencyDetector", Scan)
    rows = ablation._ablation_encryption(setup_experiment, False)
    plain = rows["unencrypted"][FileTechnique.name]
    encrypted = rows["encrypted"][FileTechnique.name]
    assert (
        plain["observations"][0]["encoded_payload_bytes"]
        == encrypted["observations"][0]["encoded_payload_bytes"]
    )
    assert plain["n_attempted"] == encrypted["n_attempted"] == 1
    assert plain["n"] == encrypted["n"] == 1
    assert "detect BOTH" not in rows["note"]


def test_byte_recovery_does_not_round_partial_match_to_perfect():
    assert stability._byte_recovery_rate(b"a" * 99999 + b"b", b"a" * 100000) < 1


def test_failed_image_creation_is_recorded_as_unavailable(setup_experiment, monkeypatch):
    class BrokenFactory:
        def __init__(self, *args):
            pass

        def create(self, **kwargs):
            raise OSError("no disk space")

    monkeypatch.setattr(stability, "RealImageFactory", BrokenFactory)
    obs = stability._run_single_stability_trial(
        FileTechnique, "fsck_f2fs", 0, 42, b"probe", "sha", setup_experiment, True
    )
    assert obs.event_executed is False
    assert obs.survived == stability.SKIP
    assert "no disk space" in obs.error


def test_truncation_is_explicitly_a_proxy(setup_experiment, monkeypatch):
    def truncate(path, blocks):
        dest = path.with_suffix(".truncated")
        dest.write_bytes(path.read_bytes())
        return dest

    monkeypatch.setattr(stability, "simulate_power_loss", truncate)
    monkeypatch.setattr(
        stability.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", "")
    )
    obs = stability._run_single_stability_trial(
        FileTechnique, "power_loss_sim", 0, 42, b"probe", "sha", setup_experiment, True
    )
    assert obs.event_kind == "image_truncation_proxy"
    assert "not power loss" in obs.event_output


def test_meta_overhead_counts_framing_and_does_not_claim_implementation(setup_experiment):
    result = ablation._ablation_meta_steg(setup_experiment)
    assert (
        result["example_metadata_framed_bytes"]
        == result["example_metadata_encrypted_len_bytes"] + 4
    )
    assert result["implemented"] is False


def test_byte_containment_counts_only_changes_outside_committed_segments(tmp_path):
    baseline = tmp_path / "baseline"
    changed = tmp_path / "changed"
    baseline.write_bytes(bytes(64))
    data = bytearray(64)
    data[10:14] = b"four"
    data[40:43] = b"bad"
    changed.write_bytes(data)
    assert capacity._unplanned_changed_bytes(baseline, changed, [(10, 4)]) == 3
    assert capacity._unplanned_changed_bytes(baseline, changed, [(10, 4), (40, 3)]) == 0


def test_transaction_provenance_retains_digest_and_compact_ranges(tmp_path):
    import json

    image = tmp_path / "image.img"
    image.write_bytes(b"payload")
    record = {
        "status": "committed",
        "technique": "nat",
        "pre_sha256": "before",
        "post_sha256": "after",
        "payload_bytes": 3,
        "plan": {"classification": "controlled_carrier_write", "ranges": [[1, 2]]},
        "segments": [
            {
                "offset": 1,
                "length": 2,
                "original_hex": "0000",
                "written_sha256": hashlib.sha256(b"ay").hexdigest(),
            }
        ],
    }
    path = image.with_name(image.name + ".f2af-nat.json")
    path.write_text(json.dumps(record))
    compact = capacity._capture_transaction(image)
    assert compact["record_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert compact["segments"] == [[1, 2, hashlib.sha256(b"ay").hexdigest()]]
    assert "original_hex" not in repr(compact)
    assert compact["planned_ranges_count"] == 1


def test_zero_fsck_returncode_with_failed_checks_is_not_success(setup_experiment, monkeypatch):
    monkeypatch.setattr(
        stability.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, "[FSCK] checking\n[Fail] corrupt filesystem", ""
        ),
    )
    obs = stability._run_single_stability_trial(
        FileTechnique, "fsck_f2fs", 0, 42, b"probe", "sha", setup_experiment, True
    )
    assert obs.event_status == "failed"
    assert obs.recovery_rate == stability.SKIP
    assert obs.event_returncode == 0


def test_transaction_cannot_launder_outside_plan_write_as_allowed(tmp_path):
    import json

    image = tmp_path / "image.img"
    image.write_bytes(bytes(64))
    record = {
        "status": "committed",
        "technique": "nat",
        "pre_sha256": "before",
        "post_sha256": "after",
        "payload_bytes": 1,
        "plan": {"ranges": [[10, 4]]},
        "segments": [
            {
                "offset": 40,
                "length": 4,
                "original_hex": "00000000",
                "written_sha256": hashlib.sha256(bytes(4)).hexdigest(),
            }
        ],
    }
    image.with_name(image.name + ".f2af-nat.json").write_text(json.dumps(record))
    with pytest.raises(ValueError, match="outside.*plan"):
        capacity._capture_transaction(image)
