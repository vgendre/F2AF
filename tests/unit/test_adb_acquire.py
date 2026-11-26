import pytest

from f2af.acquisition.adb_acquire import ADBError, ADBImageAcquirer


class FakeAcquirer(ADBImageAcquirer):
    def __init__(self, responses: dict[str, str] | None = None):
        self.serial = "serial-1"
        self.adb_path = "adb"
        self.timeout = 60
        self._adb_version = "Android Debug Bridge version 1.0.41"
        self.responses = responses or {}
        self.shell_cmds: list[str] = []
        self.root_attempted = False

    def _run(self, args: list[str], use_serial: bool = True, timeout: int | None = None) -> str:
        if args and args[0] == "shell":
            cmd = args[1]
            self.shell_cmds.append(cmd)
            for needle, response in self.responses.items():
                if needle in cmd:
                    if response == "__ADB_ERROR__":
                        raise ADBError(f"failed command: {cmd}")
                    return response
            return ""
        if args and args[0] == "root":
            self.root_attempted = True
            return ""
        return ""


def test_rejects_malicious_partition_name():
    acq = FakeAcquirer()

    with pytest.raises(ADBError, match="Partition names"):
        acq.discover_partition_path("userdata;reboot")


def test_rejects_malicious_device_path():
    acq = FakeAcquirer()

    with pytest.raises(ADBError, match="Unsafe"):
        acq.compute_sha256_on_device("/dev/block/userdata;reboot")


def test_discover_partition_quotes_remote_shell_argument():
    acq = FakeAcquirer(
        {
            "ls -la /dev/block/by-name/userdata": (
                "lrwxrwxrwx root root userdata -> /dev/block/dm-0\n"
            ),
            "realpath /dev/block/by-name/userdata": "/dev/block/dm-0\n",
        }
    )

    assert acq.discover_partition_path("userdata") == "/dev/block/dm-0"
    assert acq.shell_cmds[0] == "ls -la /dev/block/by-name/userdata 2>/dev/null || echo 'NOT_FOUND'"
    assert ";" not in " ".join(acq.shell_cmds)


def test_compute_sha256_builds_quoted_dd_pipeline():
    digest = "a" * 64
    acq = FakeAcquirer({"sha256sum": f"{digest}  -\n"})

    assert acq.compute_sha256_on_device("/dev/block/by-name/userdata", count=8) == digest
    cmd = acq.shell_cmds[-1]
    assert "dd if=/dev/block/by-name/userdata bs=4096 count=8" in cmd
    assert cmd.endswith("2>/dev/null | sha256sum")
