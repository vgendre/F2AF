"""
experiments.exp_capacity
=========================
Experiment E1: Capacity Measurement

Design:  N images per (size, technique) cell, where N defaults to 10
         (configurable via ExperimentConfig.n_images_per_size). Sizes
         {64, 256, 1024} MiB × 6 techniques.
Stats:   BCa bootstrap 95% CI, Kruskal-Wallis, Cliff's delta, Bonferroni
Output:  results/reproduction_n10/E1_capacity_*.json
"""

from __future__ import annotations

import json
import logging
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass

from f2af.analysis.statistics import (
    bonferroni_correction,
    bootstrap_ci,
    cliffs_delta,
    dunn_posthoc,
    kruskal_wallis_test,
    multiple_comparison_correction,
    power_analysis,
)
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES
from f2af.techniques.base import FRAME_HEADER_LEN
from f2af.techniques.selection import make_technique

from .config import ExperimentConfig
from .environment import capture as capture_env
from .image_factory import MockImageFactory, RealImageFactory

logger = logging.getLogger(__name__)

# Fill levels at which actual payload write is attempted (fraction of max capacity).
# Each condition gets a disposable copy of the pristine image. These levels
# exercise the advertised payload capacity; they are not independent images.
FILL_LEVELS_PCT = [25, 50, 75, 100]


@dataclass
class CapacityObservation:
    """Single capacity measurement from one image."""

    technique_name: str
    technique_region: str
    image_size_mb: int
    image_index: int
    fill_level_pct: int  # fraction of capacity written (25 | 50 | 75 | 100)
    seed: int
    capacity_bytes: int  # technique.capacity() — theoretical maximum
    fill_bytes: int  # actual bytes successfully written at this fill level
    write_success: bool  # True if write+read-back verified at this fill level
    image_sha256: str
    image_sha256_post_write: str  # SHA-256 after write (empty string if no write attempted)
    integrity_verified: bool  # False: confined-region writes are not verified here
    elapsed_s: float
    requested_payload_bytes: int = 0
    framed_bytes: int = 0
    bytes_written: int = 0
    error: str | None = None
    status: str = "ok"
    restoration_verified: bool = False
    unplanned_changed_bytes: int | None = None
    mutation: dict | None = None

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


def run_capacity_experiment(
    config: ExperimentConfig,
    use_real_images: bool = True,
    dry_run: bool = False,
) -> dict:
    """
    Run Experiment E1: capacity measurement across all techniques and sizes.

    Parameters
    ----------
    config : ExperimentConfig
        Experiment parameters (sizes, N, seeds).
    use_real_images : bool
        If True, use RealImageFactory (requires Linux + mkfs.f2fs).
        If False, use MockImageFactory (CI/non-Linux mode).
    dry_run : bool
        If True, run 1 image per cell instead of config.n_images_per_size
        (for fast smoke tests).

    Returns
    -------
    dict
        Complete results including raw observations and statistical analysis.
    """
    env = capture_env(seed=config.seed_base, experiment_id="E1_capacity")

    n_per_size = 1 if dry_run else config.n_images_per_size
    logger.info(
        "E1 Capacity: %d images × %d sizes × %d techniques (dry_run=%s)",
        n_per_size,
        len(config.image_sizes_mb),
        len(ALL_TECHNIQUES),
        dry_run,
    )

    factory_class = RealImageFactory if use_real_images else MockImageFactory
    failures = []

    all_observations: list[CapacityObservation] = []

    for size_mb in config.image_sizes_mb:
        config.images_dir.mkdir(parents=True, exist_ok=True)
        factory = factory_class(config.images_dir)

        for idx in range(n_per_size):
            seed = config.seed_for(size_mb, idx)

            try:
                img_path = factory.create(size_mb=size_mb, seed=seed, index=idx)
            except Exception as e:
                logger.warning("Image creation failed (size=%dMB, idx=%d): %s", size_mb, idx, e)
                failures.append(
                    {
                        "image_size_mb": size_mb,
                        "image_index": idx,
                        "stage": "create",
                        "error": str(e),
                    }
                )
                continue

            try:
                with F2FSImage(img_path, writable=False, seed=seed) as img:
                    sha = img.sha256

                for TClass in ALL_TECHNIQUES:
                    # Read theoretical capacity once (read-only image)
                    t0 = time.monotonic()
                    capacity_error = None
                    try:
                        with F2FSImage(img_path, writable=False, seed=seed) as img:
                            cap = make_technique(img, TClass, seed=seed).capacity()
                    except Exception as exc:
                        logger.warning(
                            "capacity() failed %s %s: %s", TClass.__name__, img_path.name, exc
                        )
                        cap = 0
                        capacity_error = f"capacity failed: {type(exc).__name__}: {exc}"

                    for fill_pct in FILL_LEVELS_PCT:
                        target_bytes = max(0, int((cap - FRAME_HEADER_LEN) * fill_pct / 100))
                        # Ensure payload fits after the 4-byte frame header.
                        # capacity() for all techniques = total hiding space
                        # (frame header included), so max payload = cap - 4.
                        target_bytes = min(target_bytes, max(0, cap - FRAME_HEADER_LEN))
                        fill_bytes = 0
                        write_ok = False
                        sha_post = ""
                        integrity_ok = False

                        error = capacity_error
                        bytes_written = 0
                        restoration_verified = False
                        unplanned_changed_bytes = None
                        mutation = None
                        status = (
                            "capacity_error"
                            if error
                            else "not_applicable"
                            if cap <= FRAME_HEADER_LEN
                            else "insufficient_capacity"
                        )
                        if target_bytes > 0 and error is None:
                            # Write a deterministic test payload at this fill level
                            import random

                            payload = random.Random(seed + fill_pct).randbytes(target_bytes)
                            trial_path = None
                            try:
                                with tempfile.NamedTemporaryFile(
                                    dir=config.images_dir, suffix=".trial.img", delete=False
                                ) as tmp:
                                    trial_path = type(img_path)(tmp.name)
                                shutil.copyfile(img_path, trial_path)
                                with F2FSImage(
                                    trial_path,
                                    writable=True,
                                    seed=seed,
                                    lab_copy=True,
                                    allow_structural_change=True,
                                ) as wimg:
                                    t = make_technique(wimg, TClass, seed=seed)
                                    bytes_written = t.write(payload)
                                # Capture post-write hash as provenance only.
                                with F2FSImage(trial_path, writable=False, seed=seed) as rimg:
                                    sha_post = rimg.sha256
                                    recovered = make_technique(rimg, TClass, seed=seed).read()
                                if recovered == payload:
                                    fill_bytes = target_bytes
                                    write_ok = True
                                else:
                                    fill_bytes = 0
                                archive = config.results_raw_dir / (
                                    f"E1_transaction_{TClass.__name__}_{size_mb}mb_{idx:03d}_fill{fill_pct}.json.gz"
                                )
                                mutation = _capture_transaction(trial_path, archive)
                                if mutation:
                                    ranges = [(part[0], part[1]) for part in mutation["segments"]]
                                    unplanned_changed_bytes = _unplanned_changed_bytes(
                                        img_path, trial_path, ranges
                                    )
                                    integrity_ok = (
                                        unplanned_changed_bytes == 0
                                        and mutation["pre_sha256"] == sha
                                        and mutation["post_sha256"] == sha_post
                                    )
                                    with F2FSImage(
                                        trial_path,
                                        writable=True,
                                        seed=seed,
                                        lab_copy=True,
                                        allow_structural_change=True,
                                    ) as restore_img:
                                        make_technique(restore_img, TClass, seed=seed).clear()
                                    with F2FSImage(
                                        trial_path, writable=False, seed=seed
                                    ) as restored:
                                        restoration_verified = restored.sha256 == sha
                                status = "ok" if write_ok else "readback_mismatch"
                            except Exception as exc:
                                error = f"write/read failed: {type(exc).__name__}: {exc}"
                                status = "error"
                            finally:
                                if trial_path is not None:
                                    _remove_trial_image(trial_path)

                        obs = CapacityObservation(
                            technique_name=TClass.name,
                            technique_region=getattr(TClass, "region", "unknown"),
                            image_size_mb=size_mb,
                            image_index=idx,
                            fill_level_pct=fill_pct,
                            seed=seed,
                            capacity_bytes=cap,
                            fill_bytes=fill_bytes,
                            write_success=write_ok,
                            image_sha256=sha,
                            image_sha256_post_write=sha_post,
                            integrity_verified=integrity_ok,
                            elapsed_s=time.monotonic() - t0,
                            requested_payload_bytes=target_bytes,
                            framed_bytes=target_bytes + FRAME_HEADER_LEN if target_bytes else 0,
                            bytes_written=bytes_written,
                            error=error,
                            status=status,
                            restoration_verified=restoration_verified,
                            unplanned_changed_bytes=unplanned_changed_bytes,
                            mutation=mutation,
                        )
                        all_observations.append(obs)

                        raw_path = config.results_raw_dir / (
                            f"E1_capacity_{TClass.__name__}_{size_mb}mb"
                            f"_{idx:03d}_fill{fill_pct}.json"
                        )
                        raw_path.parent.mkdir(parents=True, exist_ok=True)
                        raw_path.write_text(json.dumps(obs.to_dict(), indent=2))

            except Exception as exc:
                logger.warning("Image processing failed for %s: %s", img_path.name, exc)
                failures.append(
                    {
                        "image_size_mb": size_mb,
                        "image_index": idx,
                        "stage": "parse",
                        "error": str(exc),
                    }
                )
            finally:
                # Clean up image to avoid disk accumulation
                try:
                    _remove_trial_image(img_path)
                except Exception:
                    pass

    # --- Statistical analysis ---
    results = {
        "experiment_id": "E1_capacity",
        "environment": env.to_dict(),
        "config": {
            "image_sizes_mb": config.image_sizes_mb,
            "n_images_per_size": n_per_size,
            "seed_base": config.seed_base,
            "dry_run": dry_run,
            "use_real_images": use_real_images,
        },
        "n_observations": len(all_observations),
        "failures": failures,
        "integrity_note": "Native writes are compared bytewise against committed ranges and restored; legacy writes lack region verification.",
        "observations_by_technique_and_size": {},
        "statistical_analysis": {},
    }

    # Group by technique × size × fill_level
    from collections import defaultdict

    # capacity_bytes: max theoretical (one value per size, deterministic)
    # fill_bytes: actual bytes at each fill level (varies — this is the main E1 stat)
    grouped_fill: dict[str, dict[int, dict[int, list[float]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(list))
    )
    grouped_cap: dict[str, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
    seen_capacity = set()
    for obs in all_observations:
        key = (obs.technique_name, obs.image_size_mb, obs.image_index)
        if key not in seen_capacity and obs.status != "capacity_error":
            grouped_cap[obs.technique_name][obs.image_size_mb].append(float(obs.capacity_bytes))
            seen_capacity.add(key)
        if obs.status not in {"capacity_error", "not_applicable"}:
            grouped_fill[obs.technique_name][obs.image_size_mb][obs.fill_level_pct].append(
                float(obs.fill_bytes)
            )

    for tech_name, size_data in grouped_cap.items():
        results["observations_by_technique_and_size"][tech_name] = {}
        for size_mb, capacities in size_data.items():
            fill_data: dict = {}
            for fill_pct in FILL_LEVELS_PCT:
                fill_vals = grouped_fill[tech_name][size_mb].get(fill_pct, [])
                if len(fill_vals) >= 2:
                    ci = bootstrap_ci(
                        fill_vals,
                        confidence=config.bootstrap_confidence,
                        n_resamples=config.bootstrap_n_resamples,
                        seed=config.seed_base,
                    )
                    fill_data[f"fill_{fill_pct}pct"] = {
                        "raw": fill_vals,
                        "ci": ci.to_dict(),
                        "latex": ci.latex(decimals=0),
                    }
                elif fill_vals:
                    fill_data[f"fill_{fill_pct}pct"] = {
                        "raw": fill_vals,
                        "note": "insufficient_samples",
                    }

            # Capacity itself (deterministic per size — report mean + note)
            mean_cap = float(sum(capacities) / len(capacities)) if capacities else 0.0
            results["observations_by_technique_and_size"][tech_name][str(size_mb)] = {
                "capacity_bytes": mean_cap,
                "n_images": len(capacities),
                "fill_level_measurements": fill_data,
            }

    # Kruskal-Wallis across techniques on fill_bytes at 100% fill, primary size.
    # fill_bytes varies across images (write errors, partial fills) → valid KW input.
    primary_size = config.image_sizes_mb[0]
    kw_groups = {
        name: grouped_fill[name].get(primary_size, {}).get(100, [])
        for name in grouped_fill
        if grouped_fill[name].get(primary_size, {}).get(100)
    }
    if len(kw_groups) >= 2:
        kw = kruskal_wallis_test(kw_groups)
        results["statistical_analysis"]["kruskal_wallis"] = kw.to_dict()

        # Dunn's post-hoc pairwise test — required when KW is significant.
        # Standard statistical reporting practice: report both Bonferroni and BH corrections.
        if kw.significant and len(kw_groups) >= 3:
            dunn = dunn_posthoc(kw_groups, alpha=config.alpha)
            results["statistical_analysis"]["dunn_posthoc"] = dunn.to_dict()

    # Power analysis
    pa = power_analysis(
        effect_size=config.effect_size_medium,
        alpha=config.alpha,
        power=config.power_target,
        n_groups=len(ALL_TECHNIQUES),
    )
    results["statistical_analysis"]["power_analysis"] = pa.to_dict()

    # Pairwise Cliff's delta + Bonferroni + BH (both corrections side by side)
    tech_names = list(grouped_fill.keys())
    if len(tech_names) >= 2:
        baseline_name = tech_names[0]
        baseline_samples = grouped_fill[baseline_name].get(primary_size, {}).get(100, [])
        p_values = []
        cliff_results = []

        for name in tech_names[1:]:
            other = grouped_fill[name].get(primary_size, {}).get(100, [])
            if len(baseline_samples) >= 2 and len(other) >= 2:
                cd = cliffs_delta(baseline_samples, other, baseline_name, name)
                cliff_results.append(cd.to_dict())

                from scipy.stats import mannwhitneyu

                _, p = mannwhitneyu(baseline_samples, other, alternative="two-sided")
                p_values.append(float(p))

        if p_values:
            mc = multiple_comparison_correction(p_values, alpha=config.alpha)
            results["statistical_analysis"]["multiple_comparison"] = mc.to_dict()
            # Keep legacy bonferroni key for backwards compatibility
            bonf = bonferroni_correction(p_values, alpha=config.alpha)
            results["statistical_analysis"]["bonferroni"] = bonf.to_dict()
            results["statistical_analysis"]["cliffs_delta"] = cliff_results

    # Save consolidated results
    out_path = config.results_raw_dir / "E1_capacity_consolidated.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2))
    logger.info("E1 results saved to %s", out_path)

    return results


def _remove_trial_image(path):
    """Remove disposable image and the transaction records tied to its name."""
    for record in path.parent.glob(path.name + ".f2af-*.json"):
        record.unlink(missing_ok=True)
    path.unlink(missing_ok=True)


def _capture_transaction(path, archive_path=None):
    """Retain compact mutation provenance and optionally the full compressed record."""
    import gzip
    import hashlib

    records = list(path.parent.glob(path.name + ".f2af-*.json"))
    if not records:
        return None
    if len(records) != 1:
        raise ValueError("Expected one transaction record for the trial image")
    raw = records[0].read_bytes()
    record = json.loads(raw)
    if record.get("status") != "committed":
        raise ValueError("Artifact requires a committed transaction record")
    plan = dict(record["plan"])
    ranges = plan.pop("ranges", [])
    from bisect import bisect_right

    ordered = sorted(ranges)
    starts = [r[0] for r in ordered]
    for segment in record["segments"]:
        at, length = segment["offset"], segment["length"]
        index = bisect_right(starts, at) - 1
        if index < 0 or length < 1 or at + length > sum(ordered[index]):
            raise ValueError("Committed segment lies outside the carrier plan")
    summary = {
        "record_sha256": hashlib.sha256(raw).hexdigest(),
        "technique": record["technique"],
        "status": record["status"],
        "pre_sha256": record["pre_sha256"],
        "post_sha256": record["post_sha256"],
        "payload_bytes": record["payload_bytes"],
        "plan": plan,
        "planned_ranges_count": len(ranges),
        "planned_ranges_sha256": hashlib.sha256(
            json.dumps(ranges, separators=(",", ":")).encode()
        ).hexdigest(),
        "segments": [[p["offset"], p["length"], p["written_sha256"]] for p in record["segments"]],
    }
    if archive_path is not None:
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        archive = gzip.compress(raw, mtime=0)
        archive_path.write_bytes(archive)
        summary["full_record_gzip"] = str(archive_path)
        summary["full_record_gzip_sha256"] = hashlib.sha256(archive).hexdigest()
    return summary


def _unplanned_changed_bytes(before, after, ranges):
    """Count changed bytes outside committed write ranges using bounded memory."""
    import numpy as np

    ordered = sorted((int(at), int(length)) for at, length in ranges)
    previous_end = 0
    for at, length in ordered:
        if at < previous_end or length <= 0:
            raise ValueError("Invalid or overlapping committed write ranges")
        previous_end = at + length
    # Size changes are always unexpected for fixed-size experimental images.
    unplanned = abs(before.stat().st_size - after.stat().st_size)
    overlap = min(before.stat().st_size, after.stat().st_size)
    offset = range_index = 0
    with before.open("rb") as original, after.open("rb") as modified:
        while offset < overlap:
            size = min(1024 * 1024, overlap - offset)
            a, b = original.read(size), modified.read(size)
            if len(a) != size or len(b) != size:
                raise OSError("Image changed size while comparing mutation ranges")
            changed = np.frombuffer(a, dtype=np.uint8) != np.frombuffer(b, dtype=np.uint8)
            while range_index < len(ordered) and sum(ordered[range_index]) <= offset:
                range_index += 1
            index = range_index
            while index < len(ordered) and ordered[index][0] < offset + size:
                at, length = ordered[index]
                changed[max(0, at - offset) : min(size, at + length - offset)] = False
                index += 1
            unplanned += int(np.count_nonzero(changed))
            offset += size
    return unplanned
