"""
experiments.device_probe
=========================
Safe USB / block-device detection and classification.

Supports three storage backends used by f2af experiments:

  Backend A — loopback   : F2FS image file on any writable directory
                           (default; no special hardware needed)

  Backend B — pendrive   : F2FS image file stored *on* a USB pendrive
                           (file-mode; pendrive is already formatted with
                           any FS; we just write an image file into it)

  Backend C — raw-device : Format a USB partition directly as F2FS
                           (destructive; for advanced lab use only)

The probe module NEVER formats or writes to any device unless explicitly
instructed. All detection is read-only.

Scientific rationale
---------------------
Using a real NAND flash pendrive (Backend B or C) instead of a loopback
image (Backend A) introduces two additional validity factors that FSI:DI
reviewers may ask about:

  1. Flash Translation Layer (FTL) effects on structural metadata (NAT,
     SIT) after wear events — not observable on loopback images.
  2. Real USB bus latency and page-erase behaviour, which affects GC
     timing in E2 (stability) experiments.

Backend B is the recommended choice for researchers without Android
hardware: same F2FS semantics, same mkfs.f2fs binary, real NAND medium.

References
----------
  Carrier (2005): File System Forensic Analysis. Addison-Wesley.
  ISO/IEC 27037:2012 — Digital evidence identification and acquisition.
  Aigbogun & Zhou (2025): CARS 2025. DOI:10.1109/CARS67163.2025.11337549
"""

from __future__ import annotations

import json
import logging
import platform
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class BlockDevice:
    """Represents a detected block device with safety classification."""

    path: str                       # e.g. /dev/sdb
    size_mb: int                    # total size in MiB
    transport: str                  # usb | sata | nvme | loop | unknown
    model: str                      # drive model string
    vendor: str                     # drive vendor string
    removable: bool                 # True for pendrive, SD card, etc.
    partitions: list[str]           # e.g. ["/dev/sdb1", "/dev/sdb2"]
    f2fs_formatted: bool            # True if any partition has F2FS superblock
    safe_for_experiment: bool       # True if removable and transport==usb
    warning: str                    # non-empty if write risk detected

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PendriveProbeResult:
    """Result of a full pendrive/device probe."""

    platform_os: str
    probed_at_utc: str
    devices: list[BlockDevice] = field(default_factory=list)
    recommended_device: str | None = None   # path of best candidate
    recommended_mode: str = "file"             # "file" | "direct"
    note: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ---------------------------------------------------------------------------
# Core probe function
# ---------------------------------------------------------------------------

def probe_devices(
    require_usb: bool = True,
    min_size_mb: int = 200,
) -> PendriveProbeResult:
    """
    Probe the system for suitable block devices.

    Parameters
    ----------
    require_usb : bool
        If True, only list removable USB devices. If False, list all
        non-system block devices (use with caution on bare-metal hosts).
    min_size_mb : int
        Minimum device size in MiB to include.

    Returns
    -------
    PendriveProbeResult
        Detected devices and recommendation.
    """
    import datetime
    result = PendriveProbeResult(
        platform_os=platform.system(),
        probed_at_utc=datetime.datetime.utcnow().isoformat() + "Z",
    )

    if platform.system() != "Linux":
        result.note = (
            "Device probing is only supported on Linux. "
            "On macOS/Windows use Backend A (loopback image) instead."
        )
        return result

    devices = _probe_linux(require_usb=require_usb, min_size_mb=min_size_mb)
    result.devices = devices

    # Pick the best candidate: smallest removable USB device
    candidates = [d for d in devices if d.safe_for_experiment]
    if candidates:
        best = min(candidates, key=lambda d: d.size_mb)
        result.recommended_device = best.path
        result.recommended_mode = "file"
        result.note = (
            f"Recommended: {best.path} ({best.size_mb} MiB, {best.model}). "
            "Use Backend B (file mode) — image files will be written to the "
            "pendrive's existing filesystem, leaving its partition table intact."
        )
    else:
        result.note = (
            "No suitable USB pendrive detected. "
            "Connect a USB pendrive (≥200 MiB) and re-run, or use Backend A "
            "(loopback images, no hardware required)."
        )

    return result


# ---------------------------------------------------------------------------
# Linux implementation
# ---------------------------------------------------------------------------

def _probe_linux(
    require_usb: bool,
    min_size_mb: int,
) -> list[BlockDevice]:
    """Enumerate block devices on Linux via /sys/block and lsblk."""

    devices = []
    sys_block = Path("/sys/block")

    if not sys_block.exists():
        logger.warning("/sys/block not found — cannot probe devices")
        return devices

    for dev_name in sorted(sys_block.iterdir()):
        name = dev_name.name

        # Skip loop devices, ram, zram, etc.
        if re.match(r"^(loop|ram|zram|dm-|md)", name):
            continue

        dev_path = f"/dev/{name}"
        if not Path(dev_path).exists():
            continue

        size_mb = _read_sysfs_int(dev_name / "size") * 512 // (1024 * 1024)
        if size_mb < min_size_mb:
            continue

        removable = _read_sysfs_int(dev_name / "removable") == 1
        transport = _detect_transport(dev_name)
        model = _read_sysfs_str(dev_name / "device" / "model")
        vendor = _read_sysfs_str(dev_name / "device" / "vendor")

        if require_usb and (not removable or transport != "usb"):
            continue

        partitions = _list_partitions(dev_name, dev_path)
        f2fs = _check_f2fs_any(dev_path, partitions)

        # Safety classification
        safe = removable and transport == "usb"
        warning = ""
        if not removable:
            warning = "NON-REMOVABLE device — do NOT use direct mode"
        elif transport not in ("usb", "unknown"):
            warning = f"Transport '{transport}' — verify before writing"

        devices.append(BlockDevice(
            path=dev_path,
            size_mb=size_mb,
            transport=transport,
            model=model.strip(),
            vendor=vendor.strip(),
            removable=removable,
            partitions=partitions,
            f2fs_formatted=f2fs,
            safe_for_experiment=safe,
            warning=warning,
        ))

    return devices


def _detect_transport(dev_path: Path) -> str:
    """Determine transport type from sysfs symlink chain."""
    try:
        resolved = str(dev_path.resolve())
        if "usb" in resolved:
            return "usb"
        if "nvme" in resolved or (dev_path.name).startswith("nvme"):
            return "nvme"
        if "ata" in resolved or "sata" in resolved:
            return "sata"
        return "unknown"
    except Exception:
        return "unknown"


def _read_sysfs_int(path: Path) -> int:
    """Read integer from sysfs file."""
    try:
        return int(path.read_text().strip())
    except Exception:
        return 0


def _read_sysfs_str(path: Path) -> str:
    """Read string from sysfs file."""
    try:
        return path.read_text().strip()
    except Exception:
        return ""


def _list_partitions(dev_path: Path, dev_str: str) -> list[str]:
    """List partition paths for a block device."""
    parts = []
    for child in sorted(dev_path.iterdir()):
        if child.name.startswith(dev_path.name):
            part = f"/dev/{child.name}"
            if Path(part).exists():
                parts.append(part)
    return parts


def _check_f2fs_any(dev_path: str, partitions: list[str]) -> bool:
    """Check if any partition on this device has an F2FS superblock."""
    targets = partitions if partitions else [dev_path]
    for target in targets[:4]:  # check first 4 partitions max
        if _has_f2fs_magic(target):
            return True
    return False


def _has_f2fs_magic(dev_path: str, offset_bytes: int = 1024) -> bool:
    """
    Check for F2FS superblock magic (0xF2F52010) at offset 1024.

    The F2FS superblock is located at byte offset 1024 within segment 0.
    Reference: fs/f2fs/super.c in Linux kernel source.
    """
    import struct
    F2FS_MAGIC = 0xF2F52010
    try:
        with open(dev_path, "rb") as f:
            f.seek(offset_bytes)
            data = f.read(4)
            if len(data) < 4:
                return False
            magic = struct.unpack("<I", data)[0]
            return magic == F2FS_MAGIC
    except (OSError, PermissionError):
        return False


# ---------------------------------------------------------------------------
# Mount-point finder (read-only, safe)
# ---------------------------------------------------------------------------

def find_pendrive_mountpoint(device_path: str) -> str | None:
    """
    Return the current mount point of a device, or None if unmounted.

    Parameters
    ----------
    device_path : str
        Block device path, e.g. /dev/sdb1.

    Returns
    -------
    Optional[str]
        Mount point string, e.g. /media/user/PENDRIVE, or None.
    """
    try:
        result = subprocess.run(
            ["findmnt", "--output", "TARGET", "--noheadings", "--source", device_path],
            capture_output=True, text=True, timeout=5
        )
        mp = result.stdout.strip()
        return mp if mp else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Pendrive workspace setup (Backend B: file mode)
# ---------------------------------------------------------------------------

def prepare_pendrive_workspace(
    mountpoint: str,
    workspace_name: str = "f2af_research",
) -> Path:
    """
    Create a dedicated research workspace directory on the pendrive.

    This is a READ-BEFORE-WRITE operation: the pendrive's existing
    filesystem and data are completely preserved. Only a new subdirectory
    is created.

    Parameters
    ----------
    mountpoint : str
        Mount point of the pendrive, e.g. /media/user/PENDRIVE.
    workspace_name : str
        Name of the workspace subdirectory.

    Returns
    -------
    Path
        Path to the created workspace directory.
    """
    mp = Path(mountpoint)
    if not mp.exists():
        raise FileNotFoundError(f"Mount point not found: {mountpoint}")

    workspace = mp / workspace_name
    workspace.mkdir(exist_ok=True)

    # Verify write permission
    test_file = workspace / ".write_test"
    try:
        test_file.write_text("ok")
        test_file.unlink()
    except OSError as e:
        raise PermissionError(
            f"Cannot write to pendrive at {workspace}: {e}\n"
            "Check that the pendrive is not write-protected or mounted read-only."
        ) from e

    logger.info("Pendrive workspace ready: %s", workspace)
    return workspace


# ---------------------------------------------------------------------------
# CLI entry point (python -m experiments.device_probe)
# ---------------------------------------------------------------------------

def _main() -> None:
    import argparse
    parser = argparse.ArgumentParser(
        description="Probe system for USB pendrive devices suitable for f2af experiments",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m experiments.device_probe            # list USB devices
  python -m experiments.device_probe --all      # list all block devices
  python -m experiments.device_probe --json     # JSON output for scripting
        """,
    )
    parser.add_argument("--all", action="store_true",
                        help="Show all block devices (not just USB)")
    parser.add_argument("--json", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--min-size", type=int, default=200,
                        help="Minimum device size in MiB (default: 200)")
    args = parser.parse_args()

    result = probe_devices(require_usb=not args.all, min_size_mb=args.min_size)

    if args.json:
        print(result.to_json())
        return

    print("\nf2af Device Probe")
    print("=" * 50)
    print(f"Platform:  {result.platform_os}")
    print(f"Probed at: {result.probed_at_utc}")
    print()

    if not result.devices:
        print("  No suitable devices found.")
        print(f"  {result.note}")
    else:
        for d in result.devices:
            status = "✓ SAFE" if d.safe_for_experiment else "⚠ CAUTION"
            f2fs_flag = " [F2FS]" if d.f2fs_formatted else ""
            print(f"  {status}  {d.path}  {d.size_mb} MiB  "
                  f"{d.transport}  {d.vendor} {d.model}{f2fs_flag}")
            if d.warning:
                print(f"           ⚠ {d.warning}")
            if d.partitions:
                print(f"           Partitions: {', '.join(d.partitions)}")

    print()
    print(f"Recommendation: {result.note}")
    print()


if __name__ == "__main__":
    _main()
