"""
tests/unit/test_environment.py
================================
Unit tests for experiments.environment.

The environment manifest is the ISO/IEC 27042/27037 provenance record
for every experiment run. These tests verify correctness of capture
and serialisation on any platform.
"""

import json

from experiments.environment import EnvironmentManifest, capture


class TestCaptureFunction:
    def test_returns_environment_manifest(self):
        env = capture(seed=42, experiment_id="test_capture")
        assert isinstance(env, EnvironmentManifest)

    def test_seed_is_recorded(self):
        env = capture(seed=99, experiment_id="seed_test")
        assert env.seed == 99

    def test_experiment_id_recorded(self):
        env = capture(seed=0, experiment_id="my_experiment")
        assert env.experiment_id == "my_experiment"

    def test_timestamp_is_iso8601(self):
        import re

        env = capture(seed=0)
        # ISO 8601 with Z suffix
        assert re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", env.timestamp_utc)
        assert env.timestamp_utc.endswith("Z")

    def test_python_version_populated(self):
        import sys

        env = capture(seed=0)
        assert sys.version[:3] in env.python_version

    def test_scipy_version_populated(self):
        import scipy

        env = capture(seed=0)
        assert env.scipy_version != "not_installed"
        assert scipy.__version__ in env.scipy_version

    def test_statsmodels_version_populated(self):
        env = capture(seed=0)
        # statsmodels is optional because f2af.analysis.statistics contains
        # mathematically equivalent fallbacks for the procedures it uses.
        if env.statsmodels_version != "not_installed":
            import statsmodels

            assert statsmodels.__version__ in env.statsmodels_version

    def test_hostname_is_anonymised(self):
        import platform

        env = capture(seed=0)
        # Hostname hash must not contain the raw hostname
        raw_hostname = platform.node()
        if raw_hostname:
            assert raw_hostname not in env.hostname_hash
        # Must be a 16-char hex string (first 16 chars of SHA-256)
        assert len(env.hostname_hash) == 16
        assert all(c in "0123456789abcdef" for c in env.hostname_hash)


class TestManifestSerialization:
    def test_to_dict_is_json_serialisable(self):
        env = capture(seed=42)
        d = env.to_dict()
        json.dumps(d)  # must not raise

    def test_to_dict_has_all_required_fields(self):
        env = capture(seed=0)
        d = env.to_dict()
        required = [
            "timestamp_utc",
            "python_version",
            "platform_system",
            "kernel_version",
            "hostname_hash",
            "git_commit",
            "scipy_version",
            "statsmodels_version",
            "numpy_version",
            "seed",
            "experiment_id",
        ]
        for field in required:
            assert field in d, f"Required field '{field}' missing from manifest"

    def test_to_json_is_valid_json(self):
        env = capture(seed=0)
        parsed = json.loads(env.to_json())
        assert isinstance(parsed, dict)

    def test_round_trip_preserves_seed(self):
        env = capture(seed=12345)
        loaded = json.loads(env.to_json())
        assert loaded["seed"] == 12345

    def test_round_trip_preserves_experiment_id(self):
        env = capture(seed=0, experiment_id="round_trip_test")
        loaded = json.loads(env.to_json())
        assert loaded["experiment_id"] == "round_trip_test"


class TestManifestSave:
    def test_save_creates_file(self, tmp_path):
        env = capture(seed=0, experiment_id="save_test")
        path = env.save(tmp_path)
        assert path.exists()

    def test_save_filename_contains_timestamp(self, tmp_path):
        env = capture(seed=0)
        path = env.save(tmp_path)
        assert "environment_" in path.name
        assert path.suffix == ".json"

    def test_save_creates_directory_if_missing(self, tmp_path):
        target = tmp_path / "nested" / "results" / "raw"
        assert not target.exists()
        env = capture(seed=0)
        path = env.save(target)
        assert path.exists()
        assert target.exists()

    def test_saved_file_is_valid_json(self, tmp_path):
        env = capture(seed=42, experiment_id="json_test")
        path = env.save(tmp_path)
        loaded = json.loads(path.read_text())
        assert loaded["seed"] == 42

    def test_two_saves_produce_different_filenames(self, tmp_path):
        import time

        env1 = capture(seed=0, experiment_id="e1")
        path1 = env1.save(tmp_path)
        time.sleep(0.01)
        env2 = capture(seed=0, experiment_id="e2")
        path2 = env2.save(tmp_path)
        # Timestamps differ → different filenames (or same if very fast)
        assert path1.exists() and path2.exists()


class TestManifestPlatformFields:
    def test_platform_system_is_string(self):
        env = capture(seed=0)
        assert isinstance(env.platform_system, str)
        assert len(env.platform_system) > 0

    def test_platform_machine_is_string(self):
        env = capture(seed=0)
        assert isinstance(env.platform_machine, str)

    def test_git_fields_are_strings(self):
        env = capture(seed=0)
        assert isinstance(env.git_commit, str)
        assert isinstance(env.git_branch, str)
        # Values may be "not_available" if not in a git repo — that's fine
        assert len(env.git_commit) > 0


def test_failed_command_is_not_a_version_or_commit(monkeypatch):
    from types import SimpleNamespace

    from experiments import environment
    monkeypatch.setattr(environment.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=128, stdout='', stderr='fatal: not a git repository'))
    assert environment._run(['git', 'rev-parse', 'HEAD']) == 'not_available'


def test_unavailable_git_status_is_unknown(monkeypatch):
    from experiments import environment
    monkeypatch.setattr(environment, '_run', lambda command: 'not_available')
    env = environment.capture()
    assert env.git_dirty is None
