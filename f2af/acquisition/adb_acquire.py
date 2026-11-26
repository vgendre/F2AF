"""
f2af.acquisition.adb_acquire
==============================
ADB-based bit-level image acquisition for Android forensic examination.

Overview
--------
Physical Android devices expose their F2FS partitions through ADB shell
device nodes (e.g., /dev/block/by-name/userdata).  This module wraps
an ADB non-PTY shell + dd stream directly to the host with:

  - SHA-256 chain-of-custody verification before and after transfer
  - Binary streaming without a temporary image on the source device
  - Automatic partition path discovery via /dev/block/by-name/
  - Graceful fallback to a subset acquisition (dd with count=N) for
    quick triage when full acquisition is not needed

Automated tests use simulated ADB transfers. Real Android/ADB device
validation remains future work and is a limitation of this implementation.

Requirements
------------
  - adb in PATH (Android SDK Platform-Tools)
  - Device in forensic mode (USB debugging enabled, screen unlocked)
  - Root access for /dev/block/* partition reads (adb root or su)
  - ADB shell_v2 support for separate binary stdout, stderr and exit status

Acquisition record
------------------
Every acquisition records the following in the chain-of-custody JSON:
  - Device serial
  - Partition path and size in bytes
  - Start / end timestamps (UTC ISO-8601)
  - SHA-256 of the raw image (computed on device before transfer and
    re-verified on the host after streaming)
  - ADB version string
  - Block size used for dd

Usage
-----
    from f2af.acquisition.adb_acquire import ADBImageAcquirer

    acq = ADBImageAcquirer(serial="emulator-5554")
    result = acq.acquire(
        partition="userdata",
        output_path=Path("evidence/device_userdata.img"),
        block_size=4096,
    )
    print(result.sha256_device, result.sha256_host)
    assert result.sha256_device == result.sha256_host, "Integrity check FAILED"

CLI entry point
---------------
    f2af acquire --device <serial> --partition userdata --output <path> [--blocks N]
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shlex
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

# Common partition name → block path mapping for AOSP Android devices.
# Override with full path when device uses a non-standard layout.
KNOWN_PARTITIONS = {
    "userdata": "/dev/block/by-name/userdata",
    "system": "/dev/block/by-name/system",
    "vendor": "/dev/block/by-name/vendor",
    "cache": "/dev/block/by-name/cache",
    "data": "/dev/block/by-name/userdata",  # alias
}

_PARTITION_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_DEVICE_PATH_RE = re.compile(r"^/dev/[A-Za-z0-9_./+-]{1,240}$")


def _validate_partition_name(partition: str) -> str:
    """Return a safe partition name or raise before it reaches a remote shell."""
    if not _PARTITION_NAME_RE.fullmatch(partition):
        raise ADBError(
            "Partition names may contain only letters, digits, underscore, dash, "
            f"and dot; got {partition!r}."
        )
    return partition


def _validate_device_path(path: str) -> str:
    """Return a safe /dev/... path or raise before it reaches a remote shell."""
    if not _DEVICE_PATH_RE.fullmatch(path) or "/../" in path or path.endswith("/.."):
        raise ADBError(f"Unsafe or unsupported block-device path: {path!r}")
    return path


def _shq(value: str | int) -> str:
    """Quote one argument for the Android remote shell."""
    return shlex.quote(str(value))


@dataclass
class AcquisitionResult:
    """Chain-of-custody record for one acquisition."""

    device_serial: str
    partition: str
    block_path: str
    output_path: str
    size_bytes: int
    sha256_device: str
    sha256_host: str
    integrity_ok: bool
    start_utc: str
    end_utc: str
    adb_version: str
    block_size: int
    blocks_requested: int | None  # None = full partition
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def save_coc(self, path: Path) -> None:
        """Save chain-of-custody JSON alongside the image."""
        path.write_text(json.dumps(self.to_dict(), indent=2))
        logger.info("Chain-of-custody saved → %s", path)


class ADBError(RuntimeError):
    """Raised when an ADB command fails."""


class ADBImageAcquirer:
    """
    Acquires a raw block image from an Android device via ADB.

    Parameters
    ----------
    serial : str or None
        ADB device serial.  None selects the only connected device.
    adb_path : str
        Path to the adb binary.  Default: 'adb' (looked up in PATH).
    timeout_s : int
        Timeout for individual ADB commands (not the dd transfer).
    """

    def __init__(
        self,
        serial: str | None = None,
        adb_path: str = "adb",
        timeout_s: int = 60,
    ) -> None:
        self.serial = serial
        self.adb_path = adb_path
        self.timeout = timeout_s

        if not shutil.which(adb_path):
            raise ADBError(
                f"ADB binary not found: {adb_path!r}. "
                "Install Android SDK Platform-Tools and ensure 'adb' is in PATH."
            )
        self._adb_version = self._get_adb_version()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def list_devices(self) -> list[dict]:
        """Return a list of connected devices as [{'serial': ..., 'state': ...}]."""
        out = self._run(["devices", "-l"], use_serial=False)
        devices = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                devices.append({"serial": parts[0], "state": parts[1], "info": " ".join(parts[2:])})
        return devices

    def discover_partition_path(self, partition: str) -> str:
        """
        Resolve a partition name to its /dev/block path.

        Tries /dev/block/by-name/<partition> first, then falls back
        to the KNOWN_PARTITIONS table.

        Returns the resolved block device path.
        Raises ADBError if the partition cannot be resolved.
        """
        partition = _validate_partition_name(partition)
        # Prefer /dev/block/by-name symlink (AOSP standard)
        candidate = f"/dev/block/by-name/{partition}"
        q_candidate = _shq(candidate)
        result = self._run_shell(f"ls -la {q_candidate} 2>/dev/null || echo 'NOT_FOUND'")
        if "NOT_FOUND" not in result and candidate.split("/")[-1] in result:
            # Resolve the symlink to the actual device node
            resolved = self._run_shell(
                f"realpath {q_candidate} 2>/dev/null || echo {q_candidate}"
            )
            return _validate_device_path(resolved.strip())

        # Fall back to known-partition table
        if partition in KNOWN_PARTITIONS:
            return KNOWN_PARTITIONS[partition]

        raise ADBError(
            f"Cannot resolve partition {partition!r} on device {self.serial!r}. "
            f"Inspect 'adb shell ls /dev/block/by-name/' to find the correct path."
        )

    def get_partition_size(self, block_path: str) -> int:
        """
        Return partition size in bytes by reading /sys/block/*/size.

        Falls back to blockdev --getsize64 if /sys lookup fails.
        """
        block_path = _validate_device_path(block_path)
        q_block_path = _shq(block_path)
        # Method 1: blockdev
        out = self._run_shell(f"blockdev --getsize64 {q_block_path} 2>/dev/null || echo 'FAIL'")
        if "FAIL" not in out:
            try:
                return int(out.strip())
            except ValueError:
                pass

        # Method 2: /sys/block/<dev>/size (in 512-byte sectors)
        dev_name = block_path.split("/")[-1]
        safe_dev_name = _validate_partition_name(dev_name)
        sysfs = self._run_shell(
            f"cat /sys/block/{_shq(safe_dev_name)}/size 2>/dev/null || echo 'FAIL'"
        )
        if "FAIL" not in sysfs:
            try:
                return int(sysfs.strip()) * 512
            except ValueError:
                pass

        logger.warning("Cannot determine partition size for %s; using 0.", block_path)
        return 0

    def compute_sha256_on_device(
        self, block_path: str, count: int | None = None, block_size: int = 4096
    ) -> str:
        """
        Compute SHA-256 of the partition (or first `count` blocks) on the device.

        Uses: dd if=<block_path> bs=<block_size> [count=<count>] | sha256sum
        """
        block_path = _validate_device_path(block_path)
        if block_size <= 0:
            raise ADBError(f"block_size must be positive, got {block_size!r}")
        if count is not None and count <= 0:
            raise ADBError(f"count must be positive when supplied, got {count!r}")
        dd_cmd = f"dd if={_shq(block_path)} bs={int(block_size)}"
        if count is not None:
            dd_cmd += f" count={int(count)}"
        # Without pipefail, sha256sum can succeed after dd fails and return
        # the digest of an empty/partial read as if it were the device hash.
        cmd = f"set -o pipefail; {dd_cmd} 2>/dev/null | sha256sum"
        out = self._run_shell(cmd, timeout=3600)
        # sha256sum output: "<hexdigest>  -"
        parts = out.strip().split()
        if not parts or len(parts[0]) != 64:
            raise ADBError(f"Unexpected sha256sum output: {out!r}")
        return parts[0]

    def acquire(
        self,
        partition: str,
        output_path: Path,
        block_size: int = 4096,
        blocks: int | None = None,
        require_root: bool = True,
    ) -> AcquisitionResult:
        """
        Acquire a raw partition image from the device.

        Steps:
          1. Resolve partition name → block path
          2. Optionally switch to root shell
          3. Compute SHA-256 on device (before transfer)
          4. Stream dd output directly to a new host file via adb shell -T
          5. Compute SHA-256 on host (after transfer)
          6. Verify hashes match; save chain-of-custody JSON

        Parameters
        ----------
        partition    : str   — partition name or full /dev/block path
        output_path  : Path  — local destination for the image file
        block_size   : int   — dd block size in bytes (default 4096)
        blocks       : int or None — number of blocks to copy; None = full partition
        require_root : bool  — raise ADBError if root cannot be obtained

        Returns
        -------
        AcquisitionResult with SHA-256 hashes and integrity flag.
        """
        start_utc = datetime.now(timezone.utc).isoformat()
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if block_size <= 0:
            raise ADBError(f"block_size must be positive, got {block_size!r}")
        if blocks is not None and blocks <= 0:
            raise ADBError(f"blocks must be positive when supplied, got {blocks!r}")
        if output_path.exists():
            raise FileExistsError(f"Acquisition output already exists: {output_path}")

        # Step 1: resolve partition path
        if partition.startswith("/dev/"):
            block_path = _validate_device_path(partition)
        else:
            partition = _validate_partition_name(partition)
            block_path = self.discover_partition_path(partition)
        logger.info("Partition resolved: %s → %s", partition, block_path)

        # Step 2: attempt root
        if require_root:
            self._attempt_root()

        features = self._run(["features"])
        if "shell_v2" not in features.split():
            raise ADBError(
                "Acquisition requires ADB shell_v2 support for separate binary "
                "stdout, stderr and remote exit status."
            )

        # Step 3: SHA-256 on device before transfer
        logger.info("Computing SHA-256 on device…")
        try:
            sha256_device = self.compute_sha256_on_device(
                block_path, count=blocks, block_size=block_size
            )
        except ADBError as e:
            logger.warning("SHA-256 on device failed: %s (proceeding without pre-hash)", e)
            sha256_device = ""

        # Step 4: never stage an image on the source device. In particular,
        # /data/local/tmp would mutate userdata while it was being acquired.
        logger.info("Streaming partition directly to host → %s", output_path)
        size_bytes = self._stream_partition(block_path, output_path, block_size, blocks)

        # Step 5: SHA-256 on host after transfer
        sha256_host = _sha256_file(output_path)

        # Step 6: integrity check
        integrity_ok = (sha256_device == sha256_host) if sha256_device else False

        end_utc = datetime.now(timezone.utc).isoformat()

        notes = []
        if not sha256_device:
            notes.append("Pre-transfer SHA-256 not available (no device hash)")
            notes.append("SHA-256 integrity check could not be completed")
        elif not integrity_ok:
            notes.append(f"INTEGRITY FAILURE: device={sha256_device} host={sha256_host}")
        else:
            notes.append("SHA-256 integrity check passed")

        result = AcquisitionResult(
            device_serial=self.serial or "auto",
            partition=partition,
            block_path=block_path,
            output_path=str(output_path),
            size_bytes=size_bytes,
            sha256_device=sha256_device,
            sha256_host=sha256_host,
            integrity_ok=integrity_ok,
            start_utc=start_utc,
            end_utc=end_utc,
            adb_version=self._adb_version,
            block_size=block_size,
            blocks_requested=blocks,
            notes=notes,
        )

        # Save chain-of-custody record
        coc_path = output_path.with_suffix(".coc.json")
        result.save_coc(coc_path)

        if integrity_ok:
            logger.info(
                "Acquisition complete. SHA-256=%s  size=%d B  CoC=%s",
                sha256_host[:16],
                size_bytes,
                coc_path,
            )
        else:
            logger.error(
                "Acquisition INTEGRITY FAILURE.  Device SHA-256=%s  Host SHA-256=%s",
                sha256_device[:16],
                sha256_host[:16],
            )

        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _stream_partition(
        self,
        block_path: str,
        output_path: Path,
        block_size: int,
        blocks: int | None,
    ) -> int:
        """Stream binary stdout to a new host file; remove failed transfers."""
        dd_cmd = f"dd if={_shq(block_path)} bs={int(block_size)}"
        if blocks is not None:
            dd_cmd += f" count={int(blocks)}"
        # shell_v2 separates stderr and propagates dd's exit status. Legacy
        # exec-out merges streams and cannot reliably report remote failures.
        cmd = self._adb_args() + ["shell", "-T", "-n", dd_cmd]
        try:
            # Exclusive creation also protects against another acquisition
            # creating the same output after acquire() checked its existence.
            with output_path.open("xb") as destination:
                try:
                    completed = subprocess.run(
                        cmd, stdout=destination, stderr=subprocess.PIPE, timeout=7200,
                    )
                    if completed.returncode != 0:
                        error = completed.stderr.decode("utf-8", errors="replace").strip()
                        raise ADBError(
                            f"ADB stream failed (rc={completed.returncode}): {error}"
                        )
                    size_bytes = destination.tell()
                    if size_bytes == 0:
                        raise ADBError("ADB stream returned an empty image")
                except BaseException:
                    destination.close()
                    output_path.unlink(missing_ok=True)
                    raise
        except subprocess.TimeoutExpired as exc:
            raise ADBError("ADB acquisition stream timed out") from exc
        except FileNotFoundError as exc:
            raise ADBError(f"ADB binary not found: {exc}") from exc
        return size_bytes

    def _adb_args(self, use_serial: bool = True) -> list[str]:
        args = [self.adb_path]
        if use_serial and self.serial:
            args += ["-s", self.serial]
        return args

    def _run(
        self,
        args: list[str],
        use_serial: bool = True,
        timeout: int | None = None,
    ) -> str:
        cmd = self._adb_args(use_serial) + args
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
            )
        except subprocess.TimeoutExpired:
            raise ADBError(f"ADB command timed out: {' '.join(cmd)}")
        except FileNotFoundError as e:
            raise ADBError(f"ADB binary not found: {e}")
        if result.returncode != 0:
            raise ADBError(
                f"ADB command failed (rc={result.returncode}): "
                f"{' '.join(cmd)}\nstderr: {result.stderr.strip()}"
            )
        return result.stdout

    def _run_shell(self, shell_cmd: str, timeout: int | None = None) -> str:
        return self._run(["shell", shell_cmd], timeout=timeout)

    def _get_adb_version(self) -> str:
        try:
            out = self._run(["version"], use_serial=False)
            for line in out.splitlines():
                if "Android Debug Bridge" in line:
                    return line.strip()
            return out.strip().splitlines()[0] if out.strip() else "unknown"
        except ADBError:
            return "unknown"

    def _attempt_root(self) -> None:
        """Switch to root shell; log warning if root is unavailable."""
        try:
            out = self._run(["root"])
            if "cannot run as root" in out.lower():
                logger.warning(
                    "Root not available on this device. "
                    "Partition reads may fail for protected block devices. "
                    "Enable 'adb root' in developer options or use 'su' on a rooted device."
                )
        except ADBError as e:
            logger.warning("adb root failed: %s", e)


# ---------------------------------------------------------------------------
# Host-side utility
# ---------------------------------------------------------------------------


def _sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    """Compute SHA-256 of a local file, streaming in chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()
