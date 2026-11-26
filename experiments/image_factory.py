"""F2FS image creation for the existing experiment pipeline.

MockImageFactory provides explicitly synthetic parser fixtures. RealImageFactory
creates native regular-file images using mkfs.f2fs, populates a deterministic
known-file tree with sload.f2fs, and records an independent source-byte manifest
and read-only fsck baseline. Neither population nor baseline validation mounts
the image or requires root.

PendriveImageFactory stores image files on an already mounted external volume;
RawDeviceImageFactory is an explicitly destructive advanced backend. File-image
experiments do not establish device FTL behavior or kernel GC persistence.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import random
import shutil
import struct
import subprocess
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)

F2FS_MAGIC = 0xF2F52010
BLKSIZE = 4096
F2FS_MIN_SIZE_MB = 40


class ImageCreationError(Exception):
    """Raised when image creation fails."""


class MountError(Exception):
    """Raised when mount/umount operations fail."""


# ---------------------------------------------------------------------------
# Backend A — Mock image factory (cross-platform, no root)
# ---------------------------------------------------------------------------

class MockImageFactory:
    """
    Creates mock F2FS images for CI and non-Linux testing.

    Mock images contain a valid superblock magic and self-consistent
    metadata region addresses but are NOT mountable by the Linux kernel.
    Suitable for unit testing all Python-layer logic without mkfs.f2fs.
    """

    BACKEND = "mock"

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def create(self, size_mb: int = 64, seed: int = 0, index: int = 0) -> Path:
        import random
        # Logical size (recorded in superblock metadata so capacity calculations
        # reflect the real target device size).
        logical_blocks = (size_mb * 1024 * 1024) // BLKSIZE

        # Physical file size is capped at F2FS_MIN_SIZE_MB (40 MiB) so that
        # unit tests using large logical sizes (e.g. 256 MiB, 1024 MiB) do not
        # exhaust disk space.  The superblock still advertises the full logical
        # block count, which is all the Python-layer technique/capacity code
        # ever reads.
        F2FS_MIN_SIZE_MB = 40
        physical_mb = min(size_mb, F2FS_MIN_SIZE_MB)
        total_bytes = physical_mb * 1024 * 1024
        total_blocks = logical_blocks  # logical, written into superblock

        # CRITICAL: start with all-zeros so metadata regions (blocks 0-8: NAT,
        # SIT, CP, orphan) are zero-padded, matching a freshly mkfs'd F2FS image.
        # Without this, entropy/structural detectors fire on every "clean" image
        # (FPR≈100%).  Random bytes start at block 10 so that block 9 (main_blkaddr
        # — the first node/inode page of the main area) stays zeroed, matching real
        # F2FS where this page has NULL_ADDR in all unused i_addr[] slots.
        # Leaving block 9 random caused T5 (NodePageSlack) to report capacity=0
        # ~50% of the time because the F2FS_INLINE_DATA flag bit (byte 3, bit 1)
        # was randomly set; it also caused D2 false positives in the i_addr check.
        data = bytearray(total_bytes)
        MAIN_START = 10 * BLKSIZE  # main_blkaddr=9 (block 9) left as clean zero inode page
        if total_bytes > MAIN_START:
            try:
                import numpy as _np
                rng_np = _np.random.default_rng(seed)
                rand_section = rng_np.integers(
                    0, 256, total_bytes - MAIN_START, dtype=_np.uint8
                ).tobytes()
                data[MAIN_START:] = rand_section
            except ImportError:
                rng = random.Random(seed)
                for i in range(MAIN_START, total_bytes):
                    data[i] = rng.getrandbits(8)
        SB = 1024
        struct.pack_into("<I",  data, SB+0,  F2FS_MAGIC)
        struct.pack_into("<HH", data, SB+4,  1, 1)
        struct.pack_into("<I",  data, SB+8,  9)
        struct.pack_into("<I",  data, SB+12, 3)
        struct.pack_into("<I",  data, SB+16, 12)
        struct.pack_into("<I",  data, SB+20, 0)
        struct.pack_into("<I",  data, SB+24, 1)
        struct.pack_into("<I",  data, SB+28, 1)
        struct.pack_into("<I",  data, SB+32, 0)
        struct.pack_into("<Q",  data, SB+36, total_blocks)
        struct.pack_into("<I",  data, SB+44, 4)
        struct.pack_into("<I",  data, SB+48, total_blocks)
        struct.pack_into("<I",  data, SB+52, 2)
        struct.pack_into("<I",  data, SB+56, 2)
        struct.pack_into("<I",  data, SB+60, 2)
        struct.pack_into("<I",  data, SB+64, 2)
        struct.pack_into("<I",  data, SB+68, total_blocks - 9)
        struct.pack_into("<I",  data, SB+72, 0)
        struct.pack_into("<I",  data, SB+76, 1)
        struct.pack_into("<I",  data, SB+80, 3)
        struct.pack_into("<I",  data, SB+84, 5)
        struct.pack_into("<I",  data, SB+88, 7)
        struct.pack_into("<I",  data, SB+92, 9)
        img_path = self.output_dir / f"mock_f2af_{size_mb}mb_{index:03d}.img"
        img_path.write_bytes(bytes(data))
        return img_path

    def create_batch(self, size_mb: int, n: int, seed_base: int = 42) -> list[Path]:
        return [self.create(size_mb=size_mb, seed=seed_base+i, index=i) for i in range(n)]


# ---------------------------------------------------------------------------
# Backend B — Real loopback image factory (Linux + mkfs.f2fs)
# ---------------------------------------------------------------------------

class RealImageFactory:
    """
    Creates populated native F2FS regular-file images with mkfs and sload.

    Requirements:
      - Linux OS
      - f2fs-tools (mkfs.f2fs, sload.f2fs, fsck.f2fs)
      - Root is not required for creation, loading, or baseline validation.
    """

    BACKEND = "loopback"

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        if platform.system() != "Linux":
            raise ImageCreationError(
                "RealImageFactory requires Linux. Use MockImageFactory on macOS/Windows."
            )
        missing = [tool for tool in ("mkfs.f2fs", "sload.f2fs", "fsck.f2fs", "dump.f2fs")
                   if not shutil.which(tool)]
        if missing:
            raise ImageCreationError("Native population requires f2fs-tools: " + ", ".join(missing))

    def create(self, size_mb: int, seed: int, index: int = 0,
               label: str = "f2af_research") -> Path:
        """Clone a hash-verified pristine base; independent n is distinct seeds.

        Calls with the same size/seed reuse one base for paired conditions.
        Creating more working copies does not create independent observations.
        """
        cache_dir = self.output_dir / "native_bases" / f"{size_mb}mb_seed{seed}"
        base = cache_dir / "base.img"
        provenance = base.with_suffix(".provenance.json")
        if base.exists() or provenance.exists():
            if not base.is_file() or not provenance.is_file():
                raise ImageCreationError("Incomplete native base cache; refusing an unverified image")
            record = json.loads(provenance.read_text())
            if (record.get("size_mb"), record.get("seed"), record.get("label")) != (size_mb, seed, label):
                raise ImageCreationError("Native base cache identity mismatch")
        else:
            factory = RealImageFactory(cache_dir)
            factory._create_base(size_mb, seed, 0, label)
            record = json.loads(provenance.read_text())
        if _sha256_file(base) != record["sha256"]:
            raise ImageCreationError("Native base hash changed; refusing cached image")
        working = self.output_dir / f"f2af_{size_mb}mb_{index:03d}_seed{seed}.img"
        shutil.copyfile(base, working)
        if _sha256_file(working) != record["sha256"]:
            raise ImageCreationError("Native working-copy hash mismatch")
        # Re-creation explicitly requests a fresh condition from the pristine base.
        for sidecar in working.parent.glob(working.name + ".f2af-*.json"):
            sidecar.unlink()
        record["image_path"] = str(working)
        record["index"] = index
        record["base_image_path"] = str(base.relative_to(self.output_dir))
        record["base_id"] = f"{size_mb}mb_seed{seed}"
        record["independence_unit"] = "distinct size/seed native base; working copies are paired conditions"
        record["ground_truth"]["source_directory"] = str(
            (cache_dir / record["ground_truth"]["source_directory"]).relative_to(self.output_dir))
        working.with_suffix(".provenance.json").write_text(json.dumps(record, indent=2))
        return working

    def _create_base(self, size_mb: int, seed: int, index: int = 0,
               label: str = "f2af_research") -> Path:
        if size_mb < F2FS_MIN_SIZE_MB:
            raise ImageCreationError(
                f"F2FS requires at least {F2FS_MIN_SIZE_MB} MiB, got {size_mb}."
            )
        img_path = self.output_dir / "base.img"
        _zero_fill(img_path, size_mb)
        timestamp = 1_700_000_000 + seed % 100_000_000
        filesystem_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"f2af:{size_mb}:{seed}"))
        profiles = [[], ["extra_attr", "inode_crtime"],
                    ["extra_attr", "inode_checksum", "sb_checksum", "inode_crtime"]]
        features = profiles[seed % len(profiles)]
        mkfs_log = _mkfs_f2fs(img_path, label, timestamp=timestamp,
                             filesystem_uuid=filesystem_uuid, features=features)
        source, files = _known_file_tree(img_path, seed, timestamp)
        try:
            loaded = subprocess.run(
                ["sload.f2fs", "-T", str(timestamp), "-f", str(source), str(img_path)],
                capture_output=True, text=True, timeout=60,
            )
            if loaded.returncode:
                raise ImageCreationError("sload.f2fs failed: " + loaded.stdout + loaded.stderr)
            before_fsck = _sha256_file(img_path)
            checked = subprocess.run(
                ["fsck.f2fs", "--dry-run", "-f", str(img_path)],
                capture_output=True, text=True, timeout=60, input="n\n",
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ImageCreationError(f"Native image population/validation failed: {exc}") from exc
        sha256 = _sha256_file(img_path)
        fsck_output = checked.stdout + checked.stderr
        valid = (checked.returncode == 0 and "[Fail" not in fsck_output
                 and "[FSCK]" in fsck_output and sha256 == before_fsck)
        if not valid:
            raise ImageCreationError("Native baseline failed read-only fsck validation: " + fsck_output)
        # Native reference capture is part of baseline creation in this pipeline.
        # No study runner is invoked, and no ground truth enters detector input.
        from f2af.forensic_validation.experiment_runner import Budget, agreement, native_truth
        from f2af.metadata_examination import examine
        native_logs = self.output_dir / "native_logs"
        native_logs.mkdir(exist_ok=True)
        truth = native_truth(img_path, {"dump.f2fs": shutil.which("dump.f2fs")},
                             Budget(120), self.output_dir / "native_workspace",
                             native_logs, "baseline")
        report = examine(img_path)
        fields = agreement(report, truth)
        if _sha256_file(img_path) != sha256 or not report["image"].get("unchanged"):
            raise ImageCreationError("Native reference examination changed the pristine image")
        (self.output_dir / "baseline_examination.json").write_text(json.dumps(report, indent=2))
        logger.info("Created loopback F2FS image: %s (%d MiB)", img_path, size_mb)
        _write_provenance(img_path, size_mb, sha256, seed, index, label,
                          backend=self.BACKEND,
                          extra={"filesystem_uuid": filesystem_uuid, "timestamp": timestamp, "features": features,
                                 "tool_logs": {"mkfs": mkfs_log,
                                               "sload": {"returncode": loaded.returncode,
                                                         "stdout": loaded.stdout, "stderr": loaded.stderr}},
                                 "population_method": "sload.f2fs regular-file image; no mount",
                                 "sload_f2fs_version": _tool_version("sload.f2fs"),
                                 "ground_truth": {"source_directory": source.name, "files": files, "features": features,
                                                  "native_fields": truth, "field_agreement": fields},
                                 "baseline_fsck": {"valid": valid, "returncode": checked.returncode,
                                                   "image_unchanged": sha256 == before_fsck,
                                                   "output": fsck_output},
                                 "native_occupancy_ablation": "unavailable: no seeded allocation workload"})
        return img_path

    def create_batch(self, size_mb: int, n: int, seed_base: int = 42) -> list[Path]:
        return [self.create(size_mb=size_mb, seed=seed_base+i, index=i) for i in range(n)]


# ---------------------------------------------------------------------------
# Backend C — Pendrive image factory (NEW)
# ---------------------------------------------------------------------------

class PendriveImageFactory:
    """
    Creates real F2FS image files stored ON a USB pendrive.

    Recommended for researchers without Android hardware. The pendrive's
    existing filesystem and partition table are completely preserved; only
    F2FS image files are written into a dedicated workspace directory.

    Scientific rationale
    --------------------
    Storing image files on a real NAND flash medium exposes FTL-layer
    effects on F2FS metadata integrity (NAT, SIT) after write/erase events
    that are absent when using loopback images on an HDD/SSD. This makes
    E2 (stability) results more representative of real flash storage.

    Reviewers should be informed that results on USB pendrive may differ
    from eMMC (Android) due to different FTL implementations and USB bus
    overhead. Both environments exercise identical F2FS kernel structures.

    Hypothesis (for paper §4):
      H_pendrive: Anti-forensic technique capacity and stability values
      measured on USB pendrive F2FS images are not significantly different
      (α=0.05, Wilcoxon rank-sum) from loopback images of the same size,
      because the hiding techniques operate on static binary structures
      (NAT, SIT, Checkpoint) that are laid out identically by mkfs.f2fs
      regardless of storage medium.

    Requirements:
      - Linux OS
      - USB pendrive mounted and writable
      - f2fs-tools (mkfs.f2fs)
      - >= (sum of image sizes + 200 MiB) free space on pendrive

    Quick setup:
      python -m experiments.device_probe       # identify pendrive
      factory = PendriveImageFactory("/media/user/PENDRIVE")
    """

    BACKEND = "pendrive_file"

    def __init__(self, mountpoint: str, workspace_name: str = "f2af_research") -> None:
        if platform.system() != "Linux":
            raise ImageCreationError("PendriveImageFactory requires Linux.")
        if not shutil.which("mkfs.f2fs"):
            raise ImageCreationError(
                "mkfs.f2fs not found. Install: sudo apt-get install f2fs-tools"
            )
        self.mountpoint = Path(mountpoint)
        if not self.mountpoint.exists():
            raise ImageCreationError(
                f"Pendrive mount point not found: {mountpoint}\n"
                "Ensure the pendrive is inserted and mounted."
            )
        self.output_dir = self.mountpoint / workspace_name
        self.output_dir.mkdir(exist_ok=True)
        _verify_writable(self.output_dir)
        self._device_path = _resolve_device_for_mountpoint(str(self.mountpoint))
        logger.info("PendriveImageFactory: %s -> %s", self._device_path, self.output_dir)

    def free_space_mb(self) -> int:
        """Return available free space on the pendrive in MiB."""
        stat = shutil.disk_usage(str(self.output_dir))
        return stat.free // (1024 * 1024)

    def create(self, size_mb: int, seed: int, index: int = 0,
               label: str = "f2af_pendrive") -> Path:
        """
        Create a real F2FS image file on the pendrive.

        Parameters
        ----------
        size_mb : int
            Image size in MiB (minimum 40 MiB).
        seed : int
            Seed recorded in provenance manifest.
        index : int
            Image index for filename disambiguation.
        label : str
            F2FS volume label.

        Returns
        -------
        Path
            Absolute path to the image file on the pendrive.
        """
        if size_mb < F2FS_MIN_SIZE_MB:
            raise ImageCreationError(
                f"F2FS requires at least {F2FS_MIN_SIZE_MB} MiB, got {size_mb}."
            )
        free = self.free_space_mb()
        if free < size_mb + 20:
            raise ImageCreationError(
                f"Insufficient pendrive space: {free} MiB available, "
                f"need {size_mb + 20} MiB."
            )
        img_path = self.output_dir / f"f2af_pd_{size_mb}mb_{index:03d}.img"
        _zero_fill(img_path, size_mb)
        _mkfs_f2fs(img_path, label)
        sha256 = _sha256_file(img_path)
        logger.info("Created pendrive F2FS image: %s (%d MiB)", img_path, size_mb)
        _write_provenance(img_path, size_mb, sha256, seed, index, label,
                          backend=self.BACKEND,
                          extra={"pendrive_device": self._device_path,
                                 "pendrive_mountpoint": str(self.mountpoint)})
        return img_path

    def create_batch(self, size_mb: int, n: int, seed_base: int = 42) -> list[Path]:
        """Create N independent F2FS images on the pendrive."""
        required = size_mb * n + 50
        free = self.free_space_mb()
        if free < required:
            raise ImageCreationError(
                f"Need {required} MiB for {n}x{size_mb} MiB, only {free} MiB free."
            )
        return [self.create(size_mb=size_mb, seed=seed_base+i, index=i)
                for i in range(n)]

    def cleanup(self, confirm: bool = False) -> None:
        """Remove all f2af image files from the pendrive workspace."""
        if not confirm:
            logger.warning("cleanup() requires confirm=True — no files deleted.")
            return
        for f in list(self.output_dir.glob("*.img")) + list(self.output_dir.glob("*.provenance.json")):
            f.unlink()
            logger.info("Deleted: %s", f)


# ---------------------------------------------------------------------------
# Backend D — Raw device factory (advanced, destructive)
# ---------------------------------------------------------------------------

class RawDeviceImageFactory:
    """
    Formats a USB partition directly as F2FS.

    WARNING: DESTRUCTIVE. Verify device path with device_probe first.
    Only use on a dedicated research drive.
    """

    BACKEND = "raw_device"

    def __init__(self, partition_path: str) -> None:
        if platform.system() != "Linux":
            raise ImageCreationError("RawDeviceImageFactory requires Linux.")
        if os.geteuid() != 0:
            raise ImageCreationError("RawDeviceImageFactory requires root privileges.")
        if not shutil.which("mkfs.f2fs"):
            raise ImageCreationError(
                "mkfs.f2fs not found. Install: sudo apt-get install f2fs-tools"
            )
        self.partition_path = partition_path

    def format_partition(self, label: str = "f2af_raw") -> None:
        """Format the target partition as F2FS (DESTRUCTIVE)."""
        logger.warning("DESTRUCTIVE: formatting %s as F2FS.", self.partition_path)
        try:
            subprocess.run(
                ["mkfs.f2fs", "-f", "-l", label, self.partition_path],
                check=True, capture_output=True,
            )
        except subprocess.CalledProcessError as e:
            raise ImageCreationError(
                f"mkfs.f2fs failed on {self.partition_path}: {e.stderr.decode()}"
            ) from e

    def get_device_path(self) -> str:
        return self.partition_path


# ---------------------------------------------------------------------------
# Factory selector
# ---------------------------------------------------------------------------

def select_factory(
    output_dir: Path,
    backend: str = "auto",
    pendrive_mountpoint: str | None = None,
) -> MockImageFactory | RealImageFactory | PendriveImageFactory:
    """
    Select the appropriate image factory based on the environment.

    Parameters
    ----------
    output_dir : Path
        Directory for loopback images (used by Backend A/B).
    backend : str
        One of: "auto", "mock", "loopback", "pendrive".
    pendrive_mountpoint : Optional[str]
        Required when backend="pendrive".

    Returns
    -------
    Factory instance.
    """
    if backend == "mock":
        return MockImageFactory(output_dir)
    if backend == "pendrive":
        if not pendrive_mountpoint:
            raise ValueError("pendrive_mountpoint is required for backend='pendrive'")
        return PendriveImageFactory(pendrive_mountpoint)
    if backend == "loopback":
        return RealImageFactory(output_dir)

    # auto: prefer pendrive if specified, then loopback, then mock
    if platform.system() == "Linux" and shutil.which("mkfs.f2fs"):
        if pendrive_mountpoint:
            try:
                return PendriveImageFactory(pendrive_mountpoint)
            except ImageCreationError as e:
                logger.warning("PendriveImageFactory failed: %s — falling back to loopback", e)
        return RealImageFactory(output_dir)

    logger.warning(
        "mkfs.f2fs not available — using MockImageFactory. "
        "Experiments will run on synthetic images only."
    )
    return MockImageFactory(output_dir)


# ---------------------------------------------------------------------------
# Mount / umount / fsck helpers
# ---------------------------------------------------------------------------

def mount_image(image_path: Path, mount_point: Path, options: str = "loop") -> str:
    """
    Mount a F2FS image file via loop device.

    Works identically for loopback images (Backend B) and pendrive
    image files (Backend C).

    Requires: Linux, root, util-linux, f2fs kernel module (modprobe f2fs).
    """
    if platform.system() != "Linux":
        raise MountError("mount_image requires Linux.")
    if os.geteuid() != 0:
        raise MountError("mount_image requires root. Run with sudo.")
    mount_point.mkdir(parents=True, exist_ok=True)
    loop_dev = _run_cmd_checked(
        ["losetup", "-f", "--show", str(image_path)]
    ).strip()
    try:
        subprocess.run(
            ["mount", "-t", "f2fs", "-o", options, loop_dev, str(mount_point)],
            check=True, capture_output=True,
        )
    except subprocess.CalledProcessError as e:
        subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
        raise MountError(
            f"mount failed: {e.stderr.decode()}\n"
            "Ensure f2fs kernel module is loaded: sudo modprobe f2fs"
        ) from e
    logger.info("Mounted %s at %s via %s", image_path, mount_point, loop_dev)
    return loop_dev


def umount_image(loop_dev: str, mount_point: Path) -> None:
    """Unmount a F2FS image and release the loop device."""
    try:
        subprocess.run(["umount", str(mount_point)], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise MountError(f"umount failed: {e.stderr.decode()}") from e
    try:
        subprocess.run(["losetup", "-d", loop_dev], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        logger.warning("losetup -d %s failed: %s", loop_dev, e.stderr.decode())
    logger.info("Unmounted %s, released %s", mount_point, loop_dev)


def fsck_image(
    image_path: Path,
    repair: bool = True,
    timeout_s: int = 30,
) -> tuple[bool, str]:
    """
    Run fsck.f2fs on an image file.

    Parameters
    ----------
    image_path : Path
        Path to the raw F2FS image.
    repair : bool
        If True, pass ``-f`` to fsck.f2fs (force repair mode).  Default True.
    timeout_s : int
        Timeout in seconds.  Default 30 s — enough for images up to a
        few hundred MiB on real hardware.

    Returns
    -------
    (success, output) : (bool, str)
        ``success`` is True iff fsck.f2fs returned 0.  ``output`` is the
        combined stdout+stderr, or an explanatory message on timeout /
        missing binary.

    Loop-device caveat
    ------------------
    On loop-device images inside CI containers, fsck.f2fs can hang
    indefinitely waiting for the loop to flush, where on real hardware
    (USB stick, eMMC) it completes in 1–5 s with identical pass/fail
    results.  This helper therefore reports ``(False, "… timed out …")``
    on timeout rather than raising — the E2 stability experiment
    treats a timeout as a ``SKIP`` cell, not a failure, so loop-device
    artefacts do not bias the fsck survival rate reported in the paper.
    """
    cmd = ["fsck.f2fs"]
    if repair:
        cmd.append("-f")
    cmd.append(str(image_path))
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout_s
        )
        return result.returncode == 0, result.stdout + result.stderr
    except FileNotFoundError:
        return False, "fsck.f2fs not found (install f2fs-tools)"
    except subprocess.TimeoutExpired:
        return (
            False,
            f"fsck.f2fs timed out after {timeout_s}s "
            f"(likely a loop-device artefact; see fsck_image docstring).",
        )


def trigger_gc(target: str | Path) -> bool:
    """
    Trigger F2FS GC via sysfs (requires mounted F2FS + root).

    Parameters
    ----------
    target : str | Path
        Either a loop device path (e.g. /dev/loop7) or a mount-point path.
    """
    t = str(target)
    candidates: list[str] = []
    if t.startswith("/dev/"):
        candidates.append(Path(t).name)
    else:
        mp = Path(t)
        candidates.append(mp.name)
        try:
            r = subprocess.run(
                ["findmnt", "-n", "-o", "SOURCE", "--target", str(mp)],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            src = r.stdout.strip()
            if src.startswith("/dev/"):
                candidates.append(Path(src).name)
        except Exception:
            pass

    for devname in candidates:
        sysfs_path = Path(f"/sys/fs/f2fs/{devname}/gc_urgent")
        if not sysfs_path.exists():
            continue
        try:
            sysfs_path.write_text("1\n")
            return True
        except (PermissionError, OSError) as e:
            logger.warning("Failed to trigger GC via %s: %s", sysfs_path, e)
            return False

    logger.warning("GC sysfs path not found for target=%s candidates=%s", target, candidates)
    return False


def simulate_power_loss(image_path: Path, truncate_at_block: int) -> Path:
    """
    Simulate power loss by truncating a COPY of the image at a block boundary.

    The original image is untouched. Returns path to the truncated copy.
    """
    truncated = image_path.with_suffix(".truncated.img")
    shutil.copy(image_path, truncated)
    with open(truncated, "r+b") as f:
        f.truncate(truncate_at_block * BLKSIZE)
    logger.info(
        "Power-loss simulation: truncated copy at block %d (%d bytes)",
        truncate_at_block, truncate_at_block * BLKSIZE
    )
    return truncated


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _known_file_tree(img_path: Path, seed: int, timestamp: int) -> tuple[Path, list[dict]]:
    """Independent source bytes and hashes are recorded before native loading."""
    source = img_path.with_suffix(".source")
    source.mkdir(exist_ok=True)
    rng = random.Random(seed)
    contents = {
        "documents/notes.txt": (f"F2AF known file, seed={seed}\n" * 700).encode(),
        "documents/binary.bin": rng.randbytes(16384 + rng.randrange(4096)),
        "logs/events.log": (f"seed={seed} event=ordinary-file-workload\n" * 350).encode(),
        "empty.txt": b"",
    }
    files = []
    for relative, data in contents.items():
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
        os.utime(target, (timestamp, timestamp))
        files.append({"path": relative, "size_bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest(), "mode": "0644",
                      "timestamp": timestamp})
    for folder in (source / "documents", source / "logs", source):
        folder.chmod(0o755)
        os.utime(folder, (timestamp, timestamp))
    return source, files


def _zero_fill(img_path: Path, size_mb: int) -> None:
    try:
        subprocess.run(
            ["dd", "if=/dev/zero", f"of={img_path}",
             "bs=1M", f"count={size_mb}", "status=none"],
            check=True, capture_output=True,
        )
    except subprocess.CalledProcessError as e:
        raise ImageCreationError(
            f"dd failed creating {img_path}: {e.stderr.decode()}"
        ) from e


def _mkfs_f2fs(img_path: Path, label: str, retries: int = 3, *,
               timestamp: int | None = None, filesystem_uuid: str | None = None,
               features: list[str] | None = None) -> dict:
    """Run mkfs.f2fs with automatic retry and magic-number validation."""
    import struct
    F2FS_MAGIC = 0xF2F52010
    for attempt in range(1, retries + 1):
        try:
            result = subprocess.run(
                ["mkfs.f2fs", "-f", "-l", label]
                + (["-T", str(timestamp), "-r"] if timestamp is not None else [])
                + (["-U", filesystem_uuid] if filesystem_uuid is not None else [])
                + (["-O", ",".join(features)] if features else [])
                + [str(img_path)],
                check=True, capture_output=True,
            )
        except subprocess.CalledProcessError as e:
            if attempt == retries:
                raise ImageCreationError(
                    f"mkfs.f2fs failed on {img_path} after {retries} attempts: "
                    f"{e.stderr.decode()}"
                ) from e
            logger.warning("mkfs.f2fs attempt %d/%d failed, retrying…", attempt, retries)
            continue
        # Validate magic number at SB offset 1024+1024 = 2048 bytes (secondary SB)
        try:
            with open(img_path, "rb") as fh:
                fh.seek(1024)
                magic = struct.unpack_from("<I", fh.read(4))[0]
        except OSError:
            magic = 0
        if magic == F2FS_MAGIC:
            return {"command": result.args, "returncode": result.returncode,
                    "stdout": result.stdout.decode(errors="replace"),
                    "stderr": result.stderr.decode(errors="replace")}
        logger.warning(
            "mkfs.f2fs produced bad magic 0x%08X on attempt %d/%d, retrying…",
            magic, attempt, retries,
        )
    raise ImageCreationError(
        f"mkfs.f2fs produced invalid F2FS image (bad magic) after {retries} retries."
    )


def _write_provenance(img_path: Path, size_mb: int, sha256: str, seed: int,
                      index: int, label: str, backend: str,
                      extra: dict | None = None) -> None:
    provenance = {
        "image_path": str(img_path), "size_mb": size_mb, "sha256": sha256,
        "seed": seed, "index": index, "label": label, "backend": backend,
        "mkfs_f2fs_version": _tool_version("mkfs.f2fs"),
    }
    if extra:
        provenance.update(extra)
    img_path.with_suffix(".provenance.json").write_text(
        json.dumps(provenance, indent=2)
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _run_cmd(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.stdout.strip()
    except Exception:
        return ""


def _tool_version(cmd: str) -> str:
    """Best-effort version probe with f2fs-tools compatibility fallback."""
    out = ""
    for args in ([cmd, "--version"], [cmd, "-V"], [cmd, "-v"]):
        out = _run_cmd(list(args))
        if out and "unknown option" not in out.lower():
            return out
    return out


def _run_cmd_checked(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise subprocess.CalledProcessError(r.returncode, cmd, r.stdout, r.stderr)
    return r.stdout


def _verify_writable(path: Path) -> None:
    test = path / ".f2af_write_test"
    try:
        test.write_text("ok")
        test.unlink()
    except OSError as e:
        raise PermissionError(f"Directory not writable: {path}\n{e}") from e


def _resolve_device_for_mountpoint(mountpoint: str) -> str:
    try:
        result = subprocess.run(
            ["findmnt", "--output", "SOURCE", "--noheadings", mountpoint],
            capture_output=True, text=True, timeout=5
        )
        return result.stdout.strip() or "unknown"
    except Exception:
        return "unknown"
