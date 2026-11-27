"""
CLI regression tests for machine-readable output and command discoverability.

Uses the mock_image_path session fixture from conftest.py so these tests run
on any platform (Ubuntu, Kali) without requiring a pre-built sample image.
"""

import json

from click.testing import CliRunner

from f2af.cli import cli


def test_examples_command_lists_core_commands():
    result = CliRunner().invoke(cli, ["examples"])

    assert result.exit_code == 0
    for command in ("parse", "verify", "reliability", "hide", "reveal", "timeline", "experiment"):
        assert command in result.output


def test_parse_json_has_no_banner(mock_image_path):
    result = CliRunner().invoke(cli, ["parse", "--image", str(mock_image_path), "--json-out"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["magic"] == "0xF2F52010"
    assert "block_count" in payload


def test_parse_json_volume_name_is_ascii_safe(mock_image_path):
    result = CliRunner().invoke(cli, ["parse", "--image", str(mock_image_path), "--json-out"])

    assert result.exit_code == 0, result.output
    result.output.encode("ascii")


def test_audit_creates_parent_output_directory(tmp_path, mock_image_path):
    output_path = tmp_path / "nested" / "results" / "audit.json"
    result = CliRunner().invoke(
        cli,
        ["audit", "--image", str(mock_image_path), "--output", str(output_path)],
    )
    assert result.exit_code == 0, result.output
    assert output_path.exists()


def test_bench_creates_parent_output_directory(tmp_path, mock_image_path):
    output_path = tmp_path / "nested" / "results" / "bench.json"
    result = CliRunner().invoke(
        cli,
        ["bench", "--image", str(mock_image_path), "--output", str(output_path)],
    )
    assert result.exit_code == 0, result.output
    assert output_path.exists()


def test_timeline_rejects_unsupported_mock_and_creates_output_directory(tmp_path, mock_image_path):
    output_dir = tmp_path / "nested" / "results" / "timeline"
    result = CliRunner().invoke(
        cli,
        [
            "timeline",
            "--image",
            str(mock_image_path),
            "--output-dir",
            str(output_dir),
            "--format",
            "json",
        ],
    )
    assert result.exit_code != 0
    assert "No usable superblock" in str(result.exception)
    assert output_dir.exists()


def test_verify_hash_only_succeeds(mock_image_path):
    result = CliRunner().invoke(cli, ["verify", "--image", str(mock_image_path)])

    assert result.exit_code == 0, result.output
    assert "SHA-256" in result.output
    assert "PASS" in result.output


def test_verify_expected_hash_match_succeeds(mock_image_path):
    import hashlib

    expected = hashlib.sha256(mock_image_path.read_bytes()).hexdigest()
    result = CliRunner().invoke(
        cli, ["verify", "--image", str(mock_image_path), "--expected-sha256", expected]
    )

    assert result.exit_code == 0, result.output
    assert "Expected match" in result.output
    assert "True" in result.output


def test_verify_expected_hash_mismatch_fails(mock_image_path):
    result = CliRunner().invoke(
        cli, ["verify", "--image", str(mock_image_path), "--expected-sha256", "0" * 64]
    )

    assert result.exit_code == 1
    assert "FAIL" in result.output


def test_verify_creates_parent_output_directory(tmp_path, mock_image_path):
    output_path = tmp_path / "nested" / "results" / "integrity.json"
    result = CliRunner().invoke(
        cli, ["verify", "--image", str(mock_image_path), "--output", str(output_path)]
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()
    payload = json.loads(output_path.read_text())
    assert payload["integrity_ok"] is True
    assert len(payload["sha256"]) == 64


def test_reliability_no_audit_succeeds(mock_image_path):
    result = CliRunner().invoke(
        cli, ["reliability", "--image", str(mock_image_path), "--repetitions", "2", "--no-audit"]
    )

    assert result.exit_code == 0, result.output
    assert "Reliability Check" in result.output
    assert "PASS" in result.output


def test_reliability_creates_parent_output_directory(tmp_path, mock_image_path):
    output_path = tmp_path / "nested" / "results" / "reliability.json"
    result = CliRunner().invoke(
        cli, [
            "reliability",
            "--image",
            str(mock_image_path),
            "--repetitions",
            "2",
            "--no-audit",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.exists()
    payload = json.loads(output_path.read_text())
    assert payload["reliable"] is True
    assert payload["repetitions"] == 2


def test_acquire_list_devices_does_not_require_output(monkeypatch):
    from f2af.acquisition.adb_acquire import ADBImageAcquirer

    monkeypatch.setattr(ADBImageAcquirer, "__init__", lambda self, serial=None: None)
    monkeypatch.setattr(ADBImageAcquirer, "list_devices", lambda self: [])
    result = CliRunner().invoke(cli, ["acquire", "--list-devices"])
    assert result.exit_code == 0, result.output
    assert "Connected ADB Devices" in result.output


def test_acquire_requires_output_for_acquisition():
    result = CliRunner().invoke(cli, ["acquire"])
    assert result.exit_code == 2
    assert "--output" in result.output


def test_legacy_detection_does_not_score_failed_tsk_parse(monkeypatch, tmp_path):
    import subprocess

    from f2af.evaluation.metrics import SKIP, evaluate_detection

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        args=a, returncode=1, stdout=b"", stderr=b"Cannot determine file system type"))
    assert evaluate_detection(tmp_path / "unavailable.img")["detected_by_tsk"] == SKIP


def test_experiment_prints_actual_csv_dir(tmp_path, monkeypatch):
    import experiments.runner as runner

    monkeypatch.setattr(runner, "run_all", lambda **kwargs: {})
    out_dir = tmp_path / "custom_run"
    result = CliRunner().invoke(
        cli,
        ["experiment", "--dry-run", "--no-real-images", "--output-dir", str(out_dir), "--single-report"],
    )
    assert result.exit_code == 0, result.output
    assert str(out_dir / "csv") in result.output
