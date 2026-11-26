"""
experiments.config
==================
Centralised experiment configuration.

All release-profile experiment parameters are defined here.
Changing any value here propagates to all downstream calculations.

Storage backends
----------------
Three storage backends are supported (see image_factory.py):

  "mock"      — MockImageFactory (cross-platform, synthetic images only)
  "loopback"  — RealImageFactory (Linux + mkfs.f2fs, loopback file)
  "pendrive"  — PendriveImageFactory (Linux + mkfs.f2fs, USB flash drive)

Set storage_backend and pendrive_mountpoint to control which backend is
used by the experiment runner.

Pendrive researcher quick-start
--------------------------------
  # 1. probe for device
  python -m experiments.device_probe

  # 2. edit this file OR pass --pendrive /media/user/PENDRIVE to runner
  storage_backend = "pendrive"
  pendrive_mountpoint = "/media/user/PENDRIVE"   # <- your mount point

  # 3. run
  python -m f2af.cli experiment --output-dir results/reproduction_n10
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ExperimentConfig:
    """
    Master configuration for all f2af experiments.

    Parameters match the release-profile experiment design.
    Changing any value here changes all downstream calculations.
    """

    # ---------- reproducibility ----------
    seed_base: int = 42
    """Base seed; image i uses seed = seed_base + size_index * 100 + i."""

    # ---------- storage backend ----------
    storage_backend: str = "auto"
    """
    Storage backend for image creation.
    "auto"      — best available (pendrive > loopback > mock)
    "mock"      — MockImageFactory (CI/offline, cross-platform)
    "loopback"  — RealImageFactory (Linux + mkfs.f2fs)
    "pendrive"  — PendriveImageFactory (USB pendrive, real NAND)
    """

    pendrive_mountpoint: str | None = None
    """
    Mount point of the USB pendrive (required when storage_backend="pendrive").
    Example: "/media/user/PENDRIVE" or "/mnt/usb".
    Run `python -m experiments.device_probe` to find yours.
    """

    pendrive_workspace: str = "f2af_research"
    """Workspace subdirectory name created on the pendrive."""

    # ---------- capacity experiment (E1) ----------
    image_sizes_mb: list[int] = field(default_factory=lambda: [64])
    n_images_per_size: int = 10
    """
    Ten seeds (42--51) at 64 MiB match the manuscript evaluation.
    """
    bootstrap_n_resamples: int = 10_000
    bootstrap_confidence: float = 0.95

    # ---------- stability experiment (E2) ----------
    n_stability_reps: int = 10
    """
    Ten repetitions per technique/event cell match the manuscript evaluation.
    Primary metric: byte recovery rate (continuous 0.0-1.0) with BCa bootstrap CI.
    """
    stability_probe_payload: bytes = b"f2af_stability_probe_32bytes____"
    stability_events: list[str] = field(default_factory=lambda: [
        "fsck_f2fs",
        "mount_umount",
        "gc_trigger",
        "power_loss_sim",
    ])

    # ---------- detection experiment (E3) ----------
    n_detection_images: int = 10
    n_clean_images_for_fpr: int = 10
    """Clean-control count; ten seeds match the manuscript evaluation."""
    payload_types: list[str] = field(default_factory=lambda: [
        "unencrypted",
        "aes256gcm_encrypted",
    ])

    # ---------- ablation experiment (E4) ----------
    ablation_payload_sizes_bytes: list[int] = field(
        default_factory=lambda: [8, 64, 512, 4096]
    )
    ablation_fill_levels_pct: list[int] = field(
        default_factory=lambda: [10, 50, 90]
    )

    # ---------- statistics ----------
    alpha: float = 0.05
    effect_size_medium: float = 0.5    # Cohen d, medium
    power_target: float = 0.80

    # ---------- paths ----------
    # All paths are anchored to the project root (the directory containing
    # experiments/config.py) so the tool works from any working directory.
    _root: Path = field(default_factory=lambda: Path(__file__).parent.parent, repr=False)
    data_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "data", repr=False)
    images_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "data" / "images", repr=False)
    baselines_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "data" / "baselines", repr=False)
    results_raw_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "results" / "raw", repr=False)
    results_tables_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "results" / "tables", repr=False)
    results_figures_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "results" / "figures", repr=False)
    paper_auto_tables_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "paper" / "auto_tables", repr=False)
    paper_auto_figures_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "paper" / "auto_figures", repr=False)

    def image_path(self, size_mb: int, index: int) -> Path:
        """Path for image i of given size."""
        return self.images_dir / f"f2af_{size_mb}mb_{index:03d}.img"

    def seed_for(self, size_mb: int, index: int) -> int:
        """Deterministic seed per (size, index) pair."""
        size_index = self.image_sizes_mb.index(size_mb)
        return self.seed_base + size_index * 100 + index

    def raw_result_path(self, experiment: str, technique: str,
                        size_mb: int, index: int) -> Path:
        """Path for a single raw result JSON file."""
        return (
            self.results_raw_dir
            / f"{experiment}_{technique}_{size_mb}mb_{index:03d}.json"
        )

    def is_pendrive_backend(self) -> bool:
        """Return True if configured to use pendrive storage."""
        return self.storage_backend == "pendrive"

    def effective_images_dir(self) -> Path:
        """
        Return the effective images directory.
        For pendrive backend, images live inside the pendrive workspace.
        """
        if self.is_pendrive_backend() and self.pendrive_mountpoint:
            return Path(self.pendrive_mountpoint) / self.pendrive_workspace
        return self.images_dir
