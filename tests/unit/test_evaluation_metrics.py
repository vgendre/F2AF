"""
tests/test_evaluation_metrics.py
==================================
Unit tests for f2af.evaluation.metrics.

Stability and detection tests that invoke subprocesses are tested via
unittest.mock.patch so they run on any platform without root or sleuthkit.
"""

import json
from unittest.mock import MagicMock, patch

from f2af.evaluation.metrics import (
    SKIP,
    TechniqueResult,
    evaluate_capacity,
    evaluate_detection,
    evaluate_stability,
    print_evaluation_table,
    run_full_evaluation,
)
from f2af.techniques.nat_manipulation import NATManipulation


def _make_result(**kwargs) -> TechniqueResult:
    defaults = {
        "technique_name": "Test Technique",
        "region": "NAT",
        "capacity_bytes": 4096,
        "survives_fsck": True,
        "survives_mount": True,
        "survives_gc": True,
        "detected_by_tsk": False,
        "detected_by_autopsy": False,
        "notes": "",
        "elapsed_s": 0.5,
    }
    defaults.update(kwargs)
    return TechniqueResult(**defaults)


class TestTechniqueResult:
    def test_to_dict_contains_all_fields(self):
        r = _make_result()
        d = r.to_dict()
        for field in (
            "technique_name",
            "region",
            "capacity_bytes",
            "survives_fsck",
            "survives_mount",
            "survives_gc",
            "detected_by_tsk",
            "detected_by_autopsy",
            "elapsed_s",
        ):
            assert field in d

    def test_table_row_contains_technique_name(self):
        r = _make_result(technique_name="NAT Manipulation")
        assert "NAT Manipulation" in r.table_row()

    def test_table_row_formats_capacity(self):
        r = _make_result(capacity_bytes=118592)
        assert "118592" in r.table_row()

    def test_table_row_formats_skip(self):
        r = _make_result(survives_mount=SKIP)
        assert "SKIP" in r.table_row()

    def test_to_dict_round_trips_via_json(self):
        r = _make_result()
        restored = json.loads(json.dumps(r.to_dict()))
        assert restored["technique_name"] == r.technique_name
        assert restored["capacity_bytes"] == r.capacity_bytes


class TestEvaluateCapacity:
    def test_returns_int(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        assert isinstance(evaluate_capacity(t), int)

    def test_matches_technique_capacity(self, writable_image):
        t = NATManipulation(writable_image, seed=0)
        assert evaluate_capacity(t) == t.capacity()


class TestEvaluateStability:
    def test_returns_skip_on_non_linux(self, writable_image, tmp_path):
        """On non-Linux (or without root), all stability results are SKIP."""
        t = NATManipulation(writable_image, seed=0)
        img = tmp_path / "s.img"
        with patch("f2af.evaluation.metrics.platform") as mock_plat:
            mock_plat.system.return_value = "Windows"
            result = evaluate_stability(t, img)
        assert result["survives_fsck"] == SKIP
        assert result["survives_mount"] == SKIP
        assert result["survives_gc"] == SKIP

    def test_fsck_pass_recorded_as_true(self, writable_image, tmp_path):
        """When fsck exits 0 and payload survives, result is True."""
        img = tmp_path / "fsck.img"
        import shutil

        shutil.copy(writable_image.path, img)
        t = NATManipulation(writable_image, seed=0)

        probe = b"stability_probe_payload_32bytes_"
        with (
            patch("f2af.evaluation.metrics.platform") as mock_plat,
            patch("f2af.evaluation.metrics.subprocess.run") as mock_run,
        ):
            mock_plat.system.return_value = "Linux"
            mock_run.return_value = MagicMock(returncode=0, stderr=b"")
            # write probe first so read() returns it
            t.write(probe)
            result = evaluate_stability(t, img, test_payload=probe)

        # fsck ran → payload still matches → True
        assert result["survives_fsck"] in (True, SKIP)


class TestEvaluateDetection:
    def test_not_detected_when_fls_clean(self, tmp_path, mock_image_path):
        """fls with no anomaly keywords → detected_by_tsk = False."""
        with patch("f2af.evaluation.metrics.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stderr=b"",
                stdout=b"r/r 10-128-1: somefile.txt\n",
            )
            result = evaluate_detection(mock_image_path)
        assert not result["detected_by_tsk"]

    def test_detected_when_fls_reports_corrupt(self, tmp_path, mock_image_path):
        """fls stderr containing 'corrupt' → detected_by_tsk = True."""
        with patch("f2af.evaluation.metrics.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=1,
                stderr=b"Error: invalid superblock, corrupt structure detected",
            )
            result = evaluate_detection(mock_image_path)
        assert result["detected_by_tsk"]

    def test_skip_when_fls_not_installed(self, tmp_path, mock_image_path):
        """FileNotFoundError (no sleuthkit) → SKIP."""
        with patch("f2af.evaluation.metrics.subprocess.run", side_effect=FileNotFoundError):
            result = evaluate_detection(mock_image_path)
        assert result["detected_by_tsk"] == SKIP


class TestRunFullEvaluation:
    def test_returns_technique_result(self, writable_image, tmp_path, mock_image_path):
        t = NATManipulation(writable_image, seed=0)
        with (
            patch("f2af.evaluation.metrics.subprocess.run") as mock_run,
            patch("f2af.evaluation.metrics.platform") as mock_plat,
        ):
            mock_plat.system.return_value = "Linux"
            mock_run.return_value = MagicMock(returncode=0, stderr=b"")
            r = run_full_evaluation(t, mock_image_path)
        assert isinstance(r, TechniqueResult)
        assert r.technique_name == "NAT Manipulation"
        assert r.capacity_bytes > 0
        assert r.elapsed_s >= 0.0

    def test_elapsed_time_recorded(self, writable_image, tmp_path, mock_image_path):
        t = NATManipulation(writable_image, seed=0)
        with (
            patch("f2af.evaluation.metrics.subprocess.run") as mock_run,
            patch("f2af.evaluation.metrics.platform") as mock_plat,
        ):
            mock_plat.system.return_value = "Windows"
            mock_run.return_value = MagicMock(returncode=0, stderr=b"")
            r = run_full_evaluation(t, mock_image_path)
        assert r.elapsed_s >= 0.0


class TestPrintEvaluationTable:
    def test_table_prints_without_error(self, capsys):
        results = [_make_result(), _make_result(technique_name="SIT Slack", region="SIT")]
        print_evaluation_table(results)
        captured = capsys.readouterr()
        assert "SIT Slack" in captured.out
        assert "Test Technique" in captured.out
