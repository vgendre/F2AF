"""
experiments
===========
Reproducible experiment suite for f2af evaluation.

Modules
-------
config          : ExperimentConfig — all parameters as single source of truth
environment     : EnvironmentManifest — ISO/IEC 27042 provenance capture
image_factory   : RealImageFactory, MockImageFactory, PendriveImageFactory,
                  RawDeviceImageFactory, select_factory, mount/fsck helpers
device_probe    : USB/pendrive detection and workspace setup (NEW)
exp_capacity    : Experiment E1 — capacity measurement (N=10, BCa CI)
exp_stability   : Experiment E2 — filesystem event survival (Wilson CI)
exp_detection   : Experiment E3 — detection resistance (4 backends)
exp_ablation    : Experiment E4 — ablation studies (4 dimensions)
csv_exporter    : CSV summaries from results/reproduction_n10/
runner          : Master runner — python -m experiments.runner

Storage backends
----------------
Backend A (Mock):     no hardware, cross-platform, synthetic images
Backend B (Loopback): Linux + mkfs.f2fs, loopback image file
Backend C (Pendrive): Linux + USB flash drive, real NAND medium
Backend D (Raw):      Linux + root + dedicated USB partition (advanced)

Usage
-----
Quick dry run (mock images, no root, ~2 min):
    python -m experiments.runner --dry-run --no-real-images

Full loopback run (real F2FS images, Linux, ~60 min):
    python -m experiments.runner

Full pendrive run (USB flash drive):
    python -m experiments.device_probe        # find your pendrive
    python -m experiments.runner --pendrive /mnt/usb

Export CSV summaries from existing results:
    python -m experiments.csv_exporter --results-dir results/reproduction_n10 --out-dir results/csv
"""
from .config import ExperimentConfig
from .environment import EnvironmentManifest
from .environment import capture as capture_environment

__all__ = ["ExperimentConfig", "capture_environment", "EnvironmentManifest"]
