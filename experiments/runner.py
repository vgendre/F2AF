"""
experiments.runner
==================
Master experiment runner — runs all experiments in sequence.

Usage:
  python -m experiments.runner --dry-run              (fast, mock images)
  python -m experiments.runner                        (full, real loopback)
  python -m experiments.runner --pendrive /mnt/usb    (full, USB pendrive)
  f2af experiment --dry-run                           (CLI equivalent)
  f2af experiment                                     (CLI full loopback run)
  f2af experiment --pendrive /mnt/usb                 (CLI pendrive run)
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

from f2af.determinism import set_global_seed

from .config import ExperimentConfig
from .environment import capture as capture_env
from .exp_ablation import run_ablation_experiment
from .exp_capacity import run_capacity_experiment
from .exp_detection import run_detection_experiment
from .exp_stability import run_stability_experiment

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger(__name__)


def run_all(
    dry_run: bool = False,
    use_real_images: bool = True,
    pendrive_mountpoint: str = None,
    single_report: bool = True,
    output_dir: str | Path | None = None,
    n_images_per_size: int | None = None,
    n_stability_reps: int | None = None,
    n_detection_images: int | None = None,
    n_clean_images_for_fpr: int | None = None,
    image_sizes_mb: list[int] | None = None,
) -> dict:
    """
    Run all experiments and generate LaTeX tables.

    Parameters
    ----------
    dry_run : bool
        If True, use minimal N (fast, for CI/testing).
    use_real_images : bool
        If True, attempt RealImageFactory or PendriveImageFactory.
        If False, use MockImageFactory (no root required).
    pendrive_mountpoint : str, optional
        If provided, use PendriveImageFactory at this mount point.
        Example: "/media/user/PENDRIVE"

    Returns
    -------
    dict
        Combined results from all experiments.
    """
    cfg = ExperimentConfig()
    if image_sizes_mb is not None:
        if (not image_sizes_mb or any(not isinstance(size, int) or isinstance(size, bool)
                                      or size < 1 for size in image_sizes_mb)
                or len(set(image_sizes_mb)) != len(image_sizes_mb)):
            raise ValueError("image_sizes_mb must contain distinct positive integer sizes")
        cfg.image_sizes_mb = list(image_sizes_mb)
    if output_dir is not None:
        cfg.results_raw_dir = Path(output_dir).resolve()
        cfg.images_dir = cfg.results_raw_dir / "images"
        cfg.baselines_dir = cfg.results_raw_dir / "baselines"
        cfg.results_tables_dir = cfg.results_raw_dir / "tables"
        cfg.results_figures_dir = cfg.results_raw_dir / "figures"

    overrides = {
        "n_images_per_size": n_images_per_size,
        "n_stability_reps": n_stability_reps,
        "n_detection_images": n_detection_images,
        "n_clean_images_for_fpr": n_clean_images_for_fpr,
    }
    for name, value in overrides.items():
        if value is not None and value < 1:
            raise ValueError(f"{name} must be >= 1")
    if n_images_per_size is not None:
        cfg.n_images_per_size = n_images_per_size
    if n_stability_reps is not None:
        cfg.n_stability_reps = n_stability_reps
    if n_detection_images is not None:
        cfg.n_detection_images = n_detection_images
    if n_clean_images_for_fpr is not None:
        cfg.n_clean_images_for_fpr = n_clean_images_for_fpr

    # Reproducibility: seed every in-process RNG from the configured base
    # seed *before* any experiment code runs.  ISO/IEC 27042 §8.2.3.
    set_global_seed(cfg.seed_base)

    # Apply pendrive configuration
    if pendrive_mountpoint:
        cfg.storage_backend = "pendrive"
        cfg.pendrive_mountpoint = pendrive_mountpoint
        logger.info("Storage backend: PENDRIVE (%s)", pendrive_mountpoint)
    elif use_real_images:
        cfg.storage_backend = "loopback"
        logger.info("Storage backend: LOOPBACK (real mkfs.f2fs images)")
    else:
        cfg.storage_backend = "mock"
        logger.info("Storage backend: MOCK (synthetic images, cross-platform)")

    env = capture_env(
        seed=cfg.seed_base,
        experiment_id="ALL_EXPERIMENTS",
        storage_backend=cfg.storage_backend,
        pendrive_mountpoint=pendrive_mountpoint or "",
    )
    env_path = env.save(cfg.results_raw_dir)
    logger.info("Environment manifest saved to %s", env_path)

    t_start = time.monotonic()
    combined: dict = {
        "environment": env.to_dict(),
        "storage_backend": cfg.storage_backend,
        "image_sizes_mb": cfg.image_sizes_mb,
        "pendrive_mountpoint": pendrive_mountpoint or "",
    }

    # E1: Capacity
    logger.info("=" * 60)
    logger.info("E1: Capacity Measurement (N=%d images per cell)",
                1 if dry_run else cfg.n_images_per_size)
    try:
        combined["E1_capacity"] = run_capacity_experiment(
            cfg,
            use_real_images=use_real_images,
            dry_run=dry_run,
        )
        logger.info("E1 complete.")
    except Exception as e:
        logger.error("E1 failed: %s", e)
        combined["E1_capacity"] = {"error": str(e)}

    # E2: Stability
    logger.info("=" * 60)
    logger.info("E2: Stability (N=%d trials per cell)",
                2 if dry_run else cfg.n_stability_reps)
    try:
        combined["E2_stability"] = run_stability_experiment(
            cfg,
            use_real_images=use_real_images,
            dry_run=dry_run,
        )
        logger.info("E2 complete.")
    except Exception as e:
        logger.error("E2 failed: %s", e)
        combined["E2_stability"] = {"error": str(e)}

    # E3: Detection
    logger.info("=" * 60)
    logger.info("E3: Detection Resistance (N=%d images per cell)",
                3 if dry_run else cfg.n_detection_images)
    try:
        combined["E3_detection"] = run_detection_experiment(
            cfg, dry_run=dry_run,
        )
        logger.info("E3 complete.")
    except Exception as e:
        logger.error("E3 failed: %s", e)
        combined["E3_detection"] = {"error": str(e)}

    # E4: Ablation
    logger.info("=" * 60)
    logger.info("E4: Ablation Studies")
    try:
        combined["E4_ablation"] = run_ablation_experiment(
            cfg, dry_run=dry_run,
        )
        logger.info("E4 complete.")
    except Exception as e:
        logger.error("E4 failed: %s", e)
        combined["E4_ablation"] = {"error": str(e)}

    # Reproducibility outputs
    logger.info("=" * 60)
    logger.info("Generating CSV summaries...")
    try:
        from .csv_exporter import export_all as export_csv

        csv_dir = cfg.results_raw_dir / "csv" if output_dir is not None else cfg._root / "results" / "csv"
        export_csv(cfg.results_raw_dir, csv_dir)
        logger.info("CSV summaries generated.")
        if single_report:
            from .consolidated_report import export_excel_report

            report_path = export_excel_report(
                cfg.results_raw_dir,
                csv_dir / "f2af_consolidated_report.xlsx",
            )
            logger.info("Consolidated report written to %s", report_path)
    except Exception as e:
        logger.error("Summary generation failed: %s", e)

    total_s = time.monotonic() - t_start
    combined["total_elapsed_s"] = round(total_s, 2)
    combined["dry_run"] = dry_run

    out = cfg.results_raw_dir / "f2af_study_corpus_n10.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(combined, indent=2, default=str)
    out.write_text(serialized)
    (cfg.results_raw_dir / "ALL_experiments_combined.json").write_text(serialized)
    logger.info("=" * 60)
    logger.info("All experiments complete in %.1fs", total_s)
    logger.info("Combined results: %s", out)
    return combined


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="f2af experiment runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m experiments.runner --dry-run                    # fast mock run (CI)
  python -m experiments.runner                              # full loopback run (Linux)
  python -m experiments.runner --pendrive /mnt/usb          # USB pendrive run
  python -m experiments.runner --no-real-images             # mock full run
        """,
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Run minimal N for each experiment (fast, for testing/CI)",
    )
    parser.add_argument(
        "--no-real-images", action="store_true",
        help="Use mock images (no root or mkfs.f2fs required)",
    )
    parser.add_argument(
        "--pendrive", metavar="MOUNTPOINT", default=None,
        help=(
            "Mount point of a USB pendrive to use for image storage. "
            "Example: --pendrive /media/user/PENDRIVE. "
            "Run `python -m experiments.device_probe` to find yours."
        ),
    )
    parser.add_argument("--n-images-per-size", type=int, default=None, help="Override E1 images per size/cell")
    parser.add_argument("--n-stability-reps", type=int, default=None, help="Override E2 repetitions per technique/event cell")
    parser.add_argument("--n-detection-images", type=int, default=None, help="Override E3 tampered images per technique/payload cell")
    parser.add_argument("--n-clean-images-for-fpr", type=int, default=None, help="Override E3 clean images used for FPR estimation")
    parser.add_argument("--image-size-mb", type=int, action="append", default=None,
                        help="Image size in MiB; repeat for multiple sizes")
    args = parser.parse_args()

    if args.pendrive and args.no_real_images:
        parser.error("--pendrive and --no-real-images are mutually exclusive.")

    run_all(
        dry_run=args.dry_run,
        use_real_images=not args.no_real_images,
        pendrive_mountpoint=args.pendrive,
        single_report=True,
        output_dir=None,
        n_images_per_size=args.n_images_per_size,
        n_stability_reps=args.n_stability_reps,
        n_detection_images=args.n_detection_images,
        n_clean_images_for_fpr=args.n_clean_images_for_fpr,
        image_sizes_mb=args.image_size_mb,
    )


if __name__ == "__main__":
    main()
