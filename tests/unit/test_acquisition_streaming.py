"""Acquisition regressions exercised through a local ADB executable double."""

import json
import subprocess
import sys

import pytest
from click.testing import CliRunner

from f2af.acquisition.adb_acquire import ADBError, ADBImageAcquirer
from f2af.acquisition.integrity import verify_image_integrity
from f2af.cli import cli


@pytest.fixture
def adb_device(tmp_path, monkeypatch):
    # Only the external device is replaced; subprocesses, binary IO, hashing,
    # chain-of-custody serialization, and the acquisition code remain real.
    data = b"\x00one\r\n\xfftwo\x00"
    source = tmp_path / "device.bin"
    source.write_bytes(data)
    log = tmp_path / "adb_calls.jsonl"
    executable = tmp_path / "adb"
    executable.write_text(
        f"#!{sys.executable}\n"
        + r"""
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
if args[:1] == ["-s"]:
    args = args[2:]
with open(os.environ["F2AF_TEST_ADB_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
data = Path(os.environ["F2AF_TEST_ADB_SOURCE"]).read_bytes()

def selected_data(command):
    opts = dict(token.split("=", 1) for token in shlex.split(command) if "=" in token)
    if "count" in opts:
        return data[:int(opts["count"]) * int(opts["bs"])]
    return data

if args[0] == "version":
    print("Android Debug Bridge version 1.0.41")
elif args[0] == "root":
    print("adbd is already running as root")
elif args[0] == "features":
    print("shell_v2\ncmd" if not os.environ.get("F2AF_TEST_ADB_LEGACY") else "cmd")
elif args[0] == "shell":
    command = args[-1]
    if args[1:3] == ["-T", "-n"]:
        if not os.environ.get("F2AF_TEST_ADB_EMPTY"):
            sys.stdout.buffer.write(selected_data(command))
        print("dd transfer statistics", file=sys.stderr)
        if os.environ.get("F2AF_TEST_ADB_STREAM_FAIL"):
            print("device read failed", file=sys.stderr)
            sys.exit(1)
    elif "sha256sum" in command:
        if os.environ.get("F2AF_TEST_ADB_HASH_READ_FAIL"):
            # Execute the pipeline against an absent host /dev/block path.
            # This catches a successful sha256sum masking dd's read failure.
            sys.exit(subprocess.run(["/bin/bash", "-c", command]).returncode)
        if os.environ.get("F2AF_TEST_ADB_HASH") == "missing":
            print("device hash unavailable", file=sys.stderr)
            sys.exit(1)
        digest = hashlib.sha256(selected_data(command)).hexdigest()
        if os.environ.get("F2AF_TEST_ADB_HASH") == "mismatch":
            digest = "0" * 64
        print(digest + "  -")
    elif command.startswith("ls -la "):
        print("userdata -> /dev/block/dm-0")
    elif command.startswith("realpath "):
        print("/dev/block/dm-0")
    elif command.startswith("stat "):
        print(len(data))
elif args[0] == "exec-out":
    # Legacy raw transport merges stderr and cannot return the remote exit code.
    sys.stdout.buffer.write(selected_data(args[1]))
    sys.stdout.buffer.write(b"dd transfer statistics\n")
elif args[0] == "pull":
    if os.environ.get("F2AF_TEST_ADB_PULL_FAIL"):
        print("permission denied", file=sys.stderr)
        sys.exit(1)
    Path(args[2]).write_bytes(data)
else:
    sys.exit(2)
"""
    )
    executable.chmod(0o755)
    monkeypatch.setenv("F2AF_TEST_ADB_LOG", str(log))
    monkeypatch.setenv("F2AF_TEST_ADB_SOURCE", str(source))
    acquirer = ADBImageAcquirer(serial="test-device", adb_path=str(executable))
    return acquirer, tmp_path / "acquired.img", log, data


def test_acquisition_streams_binary_to_host_without_device_writes(adb_device):
    acq, output, log, data = adb_device

    result = acq.acquire("userdata", output, require_root=False)

    assert output.read_bytes() == data
    assert result.size_bytes == len(data)
    assert result.integrity_ok is True
    commands = [json.loads(line) for line in log.read_text().splitlines()]
    assert any(command[:3] == ["shell", "-T", "-n"] for command in commands)
    assert not any(command[0] == "pull" for command in commands)
    assert not any("of=" in " ".join(command) for command in commands)
    verified = verify_image_integrity(output, coc_path=output.with_suffix(".coc.json"))
    assert verified.matches_coc_device is True
    assert verified.matches_coc_host is True


def test_acquisition_stream_respects_requested_block_count(adb_device):
    acq, output, _log, _data = adb_device

    result = acq.acquire("userdata", output, block_size=4, blocks=2, require_root=False)

    assert output.read_bytes() == b"\x00one\r\n\xfft"
    assert result.size_bytes == 8
    assert result.integrity_ok is True


def test_failed_adb_command_exit_one_is_rejected(adb_device, monkeypatch):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_PULL_FAIL", "1")

    with pytest.raises(ADBError, match="permission denied"):
        acq._run(["pull", "remote", str(output)])


def test_failed_stream_does_not_leave_successful_evidence(adb_device, monkeypatch):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_STREAM_FAIL", "1")

    with pytest.raises(ADBError, match="device read failed"):
        acq.acquire("userdata", output, require_root=False)

    assert not output.exists()
    assert not output.with_suffix(".coc.json").exists()


def test_acquisition_refuses_transport_without_separate_stderr_and_exit_status(
    adb_device, monkeypatch
):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_LEGACY", "1")

    with pytest.raises(ADBError, match="shell_v2"):
        acq.acquire("userdata", output, require_root=False)

    assert not output.exists()


def test_empty_stream_is_rejected(adb_device, monkeypatch):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_EMPTY", "1")

    with pytest.raises(ADBError, match="empty image"):
        acq.acquire("userdata", output, require_root=False)

    assert not output.exists()
    assert not output.with_suffix(".coc.json").exists()


def test_hash_pipeline_cannot_mask_device_read_failure(adb_device, monkeypatch):
    acq, _output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_HASH_READ_FAIL", "1")

    with pytest.raises(ADBError, match="rc=1"):
        acq.compute_sha256_on_device("/dev/block/f2af-test-absent", count=1)


@pytest.mark.parametrize("failure", ["timeout", "missing_binary"])
def test_stream_process_errors_remove_partial_host_image(adb_device, monkeypatch, failure):
    acq, output, _log, _data = adb_device
    run = subprocess.run

    def fail_stream(cmd, **kwargs):
        if "-T" in cmd:
            kwargs["stdout"].write(b"partial image")
            if failure == "timeout":
                raise subprocess.TimeoutExpired(cmd, 7200)
            raise FileNotFoundError("adb disappeared")
        return run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", fail_stream)

    with pytest.raises(ADBError, match="timed out" if failure == "timeout" else "binary not found"):
        acq.acquire("userdata", output, require_root=False)

    assert not output.exists()
    assert not output.with_suffix(".coc.json").exists()


def test_acquisition_does_not_overwrite_existing_image(adb_device):
    acq, output, _log, _data = adb_device
    output.write_bytes(b"existing evidence")

    with pytest.raises(FileExistsError):
        acq.acquire("userdata", output, require_root=False)

    assert output.read_bytes() == b"existing evidence"


def test_missing_device_hash_never_records_integrity_pass(adb_device, monkeypatch):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_HASH", "missing")

    result = acq.acquire("userdata", output, require_root=False)

    assert result.integrity_ok is False
    notes = json.loads(output.with_suffix(".coc.json").read_text())["notes"]
    assert any("not available" in note for note in notes)
    assert not any("passed" in note.lower() for note in notes)


@pytest.mark.parametrize("device_hash", ["missing", "mismatch"])
def test_cli_acquisition_integrity_failure_exits_nonzero(adb_device, monkeypatch, device_hash):
    acq, output, _log, _data = adb_device
    monkeypatch.setenv("F2AF_TEST_ADB_HASH", device_hash)
    monkeypatch.setattr("f2af.acquisition.adb_acquire.ADBImageAcquirer", lambda serial: acq)

    result = CliRunner().invoke(cli, ["acquire", "--output", str(output), "--no-root"])

    assert result.exit_code == 1, result.output
    assert "FAIL" in result.output
    assert "Acquisition complete" not in result.output
    assert json.loads(output.with_suffix(".coc.json").read_text())["integrity_ok"] is False


def test_cli_verified_acquisition_exits_successfully(adb_device, monkeypatch):
    acq, output, _log, _data = adb_device
    monkeypatch.setattr("f2af.acquisition.adb_acquire.ADBImageAcquirer", lambda serial: acq)

    result = CliRunner().invoke(cli, ["acquire", "--output", str(output), "--no-root"])

    assert result.exit_code == 0, result.output
    assert "PASS" in result.output
    assert "Acquisition complete" in result.output
