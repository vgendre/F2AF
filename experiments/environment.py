"""
experiments.environment
========================
Environment manifest capture for reproducibility.

Experiment runs record selected environment and tool details for provenance.
Include this record with experiment outputs; it is not a certification or complete system image.

Records implementation versions and run context to support review.
It does not establish compliance with any ISO/IEC standard or journal artifact policy.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class EnvironmentManifest:
    """Complete execution environment for one experiment run."""

    timestamp_utc: str
    python_version: str
    platform_system: str
    platform_release: str
    platform_machine: str
    kernel_version: str
    hostname_hash: str               # anonymised SHA-256 of hostname
    git_commit: str
    git_dirty: bool | None
    git_branch: str
    mkfs_f2fs_version: str
    fsck_f2fs_version: str
    f2fs_tools_package: str
    sleuthkit_version: str
    scipy_version: str
    statsmodels_version: str
    numpy_version: str
    pandas_version: str
    cryptography_version: str
    construct_version: str
    seed: int
    experiment_id: str
    storage_backend: str = "unknown"     # NEW: mock | loopback | pendrive | raw_device
    pendrive_mountpoint: str = ""        # NEW: pendrive mount point if applicable
    notes: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)

    def to_json(self) -> str:
        """Serialise to formatted JSON string."""
        return json.dumps(self.to_dict(), indent=2)

    def save(self, results_dir: Path) -> Path:
        """
        Save manifest to results_dir/environment_{timestamp}.json.

        Parameters
        ----------
        results_dir : Path
            Directory to write the manifest file.

        Returns
        -------
        Path
            The path of the written manifest file.
        """
        results_dir.mkdir(parents=True, exist_ok=True)
        ts = self.timestamp_utc.replace(":", "-").replace(".", "-")
        out = results_dir / f"environment_{ts}.json"
        out.write_text(self.to_json())
        return out


def _run(cmd: list[str]) -> str:
    """Run a command and return stripped stdout, or empty string on failure."""
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10
        )
        if r.returncode != 0:
            return "not_available"
        return r.stdout.strip() or r.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return "not_available"


def _pkg_version(pkg: str) -> str:
    """Return installed package version or 'not_installed'."""
    try:
        import importlib.metadata
        return importlib.metadata.version(pkg)
    except Exception:
        return "not_installed"


def _tool_version(cmd: str) -> str:
    """
    Return tool version text with compatibility fallbacks.

    Some Kali builds of f2fs-tools use '-V' but not '--version'.
    """
    for args in ([cmd, "--version"], [cmd, "-V"], [cmd, "-v"]):
        out = _run(list(args))
        if out and out != "not_available" and "unknown option" not in out.lower():
            return out
    return out


def capture(
    seed: int = 0,
    experiment_id: str = "unnamed",
    storage_backend: str = "unknown",
    pendrive_mountpoint: str = "",
) -> EnvironmentManifest:
    """
    Capture the complete current execution environment.

    Parameters
    ----------
    seed : int
        The RNG seed used in this experiment run.
    experiment_id : str
        A short identifier for the experiment (e.g., "E1_capacity_64mb").
    storage_backend : str
        Storage backend in use ("mock", "loopback", "pendrive", "raw_device").
    pendrive_mountpoint : str
        Mount point if storage_backend is "pendrive".

    Returns
    -------
    EnvironmentManifest
    """
    hostname = platform.node()
    hostname_hash = hashlib.sha256(hostname.encode()).hexdigest()[:16]

    git_commit = _run(["git", "rev-parse", "HEAD"])
    git_dirty_out = _run(["git", "status", "--porcelain"])
    git_branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"])

    mkfs_ver = _tool_version("mkfs.f2fs")
    fsck_ver = _tool_version("fsck.f2fs")
    f2fs_pkg = _run(["dpkg-query", "-W", "-f=${Version}", "f2fs-tools"])
    tsk_ver = _run(["fls", "-V"])

    return EnvironmentManifest(
        timestamp_utc=datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat().replace("+00:00", "Z"),
        python_version=sys.version,
        platform_system=platform.system(),
        platform_release=platform.release(),
        platform_machine=platform.machine(),
        kernel_version=platform.uname().release,
        hostname_hash=hostname_hash,
        git_commit=git_commit,
        git_dirty=None if git_dirty_out == "not_available" else bool(git_dirty_out),
        git_branch=git_branch,
        mkfs_f2fs_version=mkfs_ver,
        fsck_f2fs_version=fsck_ver,
        f2fs_tools_package=(
            f2fs_pkg[:100] if f2fs_pkg != "not_available" else "not_available"
        ),
        sleuthkit_version=(
            tsk_ver[:60] if tsk_ver != "not_available" else "not_available"
        ),
        scipy_version=_pkg_version("scipy"),
        statsmodels_version=_pkg_version("statsmodels"),
        numpy_version=_pkg_version("numpy"),
        pandas_version=_pkg_version("pandas"),
        cryptography_version=_pkg_version("cryptography"),
        construct_version=_pkg_version("construct"),
        seed=seed,
        experiment_id=experiment_id,
        storage_backend=storage_backend,
        pendrive_mountpoint=pendrive_mountpoint,
    )
