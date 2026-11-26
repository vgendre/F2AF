"""
experiments.exp_stability
==========================
Experiment E2: Stability Under Filesystem Events

Design:  Binary outcome (survived/failed) per technique × event × N=10 reps
Events:  fsck_f2fs | mount_umount | gc_trigger | power_loss_sim
Stats:   Percentile bootstrap mean recovery CI (n >= 2), Wilson binary CI
Output:  results/reproduction_n10/E2_stability_*.json

Maps directly to: paper Table 3 (stability columns).

Native events require real images and host capabilities; invalid, unavailable,
or unverified events are unscored. power_loss_sim is an image truncation proxy.
GC requests are not treated as proof of collection.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import math
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from f2af.crypto.engine import encrypt
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES
from f2af.techniques.selection import make_technique

from .config import ExperimentConfig
from .environment import capture as capture_env
from .exp_capacity import _remove_trial_image
from .image_factory import (
    MockImageFactory,
    RealImageFactory,
    mount_image,
    simulate_power_loss,
    trigger_gc,
    umount_image,
)

logger = logging.getLogger(__name__)
SKIP = "SKIP"


def _chmod_if_supported(path: Path, mode: int) -> str:
    """Apply chmod when the backing filesystem supports it."""
    try:
        path.chmod(mode)
        return ""
    except OSError as e:
        if e.errno in (errno.EPERM, errno.EACCES):
            return f"chmod({oct(mode)}) skipped: {e}"
        raise


def _byte_recovery_rate(recovered: bytes | None, probe: bytes) -> float:
    """
    Compute fraction of payload bytes correctly recovered (0.0–1.0).

    More informative than binary survived/failed: a technique that recovers
    95% of bytes is meaningfully better than one that recovers 0%, even if
    neither passes the full SHA-256 equality check.  This continuous measure
    supports reporting partial recovery without rounding it to full recovery.
    """
    if not recovered or len(probe) == 0:
        return 0.0
    cmp_len = min(len(recovered), len(probe))
    matches = sum(a == b for a, b in zip(recovered[:cmp_len], probe[:cmp_len]))
    return matches / len(probe)


@dataclass
class StabilityObservation:
    """Single stability trial result."""

    technique_name: str
    event: str
    trial_index: int
    survived: bool | str  # True | False | "SKIP" — kept for backward compat
    recovery_rate: float | str  # 0.0–1.0 byte-level match fraction, or "SKIP"
    payload_sha256_before: str
    payload_sha256_after: str
    image_sha256_pre_event: str  # image hash after probe write, before event (CFTT baseline)
    event_output: str
    error: str | None
    elapsed_s: float
    event_executed: bool = False
    event_status: str = "unavailable"
    event_returncode: int | None = None
    event_kind: str = ""

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


def _wilson_ci_for_paper(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """
    Wilson score interval for binary proportion (used only in paper Table captions).

    E2 primary metric is continuous byte-recovery rate with percentile bootstrap CI.
    This function is retained for paper-level reporting of full-recovery count
    (survived=True) as a binary proportion using the actual observation count.

    References: Agresti & Coull (1998); Wilson (1927).
    """
    if n == 0:
        return (0.0, 1.0)

    from scipy.stats import norm

    z = norm.ppf(1 - (1 - confidence) / 2)
    p_hat = successes / n
    denominator = 1 + z**2 / n
    centre = (p_hat + z**2 / (2 * n)) / denominator
    margin = (z * math.sqrt(p_hat * (1 - p_hat) / n + z**2 / (4 * n**2))) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def run_stability_experiment(
    config: ExperimentConfig,
    use_real_images: bool = True,
    dry_run: bool = False,
) -> dict:
    """
    Run Experiment E2: stability across filesystem events.

    Parameters
    ----------
    config : ExperimentConfig
    use_real_images : bool
        If False, mount/gc events are skipped automatically.
    dry_run : bool
        If True, run 2 reps instead of the configured n=10.

    Returns
    -------
    dict  Complete results with binary outcomes and Wilson CIs.
    """
    env = capture_env(seed=config.seed_base, experiment_id="E2_stability")
    n_reps = 2 if dry_run else config.n_stability_reps
    probe = config.stability_probe_payload

    encrypted_probe = encrypt(probe, "f2af_stability_pw")

    # Include volatile techniques: their failed recovery is an experimental result.
    stable_techniques = list(ALL_TECHNIQUES)

    observations: list[StabilityObservation] = []

    for TClass in stable_techniques:
        for event in config.stability_events:
            for trial in range(n_reps):
                seed = config.seed_base + trial
                obs = _run_single_stability_trial(
                    TClass=TClass,
                    event=event,
                    trial=trial,
                    seed=seed,
                    probe=encrypted_probe,
                    probe_sha=hashlib.sha256(encrypted_probe).hexdigest(),
                    config=config,
                    use_real_images=use_real_images,
                )
                observations.append(obs)

                raw_path = (
                    config.results_raw_dir
                    / f"E2_stability_{TClass.__name__}_{event}_{trial:02d}.json"
                )
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_text(json.dumps(obs.to_dict(), indent=2))

    # Aggregate results — track SKIP separately from actual outcomes.
    # SKIP means no valid recovery observation: unavailable, failed, or unverified event.
    # recovery_rates: continuous 0.0–1.0 byte-level recovery fraction per trial.
    from collections import defaultdict

    import numpy as np

    rates_agg: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    skip_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for obs in observations:
        if obs.recovery_rate == SKIP:
            skip_counts[obs.technique_name][obs.event] += 1
        else:
            rates_agg[obs.technique_name][obs.event].append(float(obs.recovery_rate))

    # Collect all (technique, event) pairs seen
    all_pairs: set[tuple] = set()
    for obs in observations:
        all_pairs.add((obs.technique_name, obs.event))

    summary: dict = {
        "experiment_id": "E2_stability",
        "environment": env.to_dict(),
        "n_trials_per_cell": n_reps,
        "metric": "byte_recovery_rate",
        "ci_method": "percentile bootstrap mean; unavailable for n < 2; Wilson full-recovery proportion",
        "observations": [obs.to_dict() for obs in observations],
        "results": {},
    }

    rng = np.random.default_rng(config.seed_base)

    for tech_name, event in sorted(all_pairs):
        if tech_name not in summary["results"]:
            summary["results"][tech_name] = {}
        rates = rates_agg[tech_name][event]
        n_skip = skip_counts[tech_name][event]
        n = len(rates)
        cell_obs = [o for o in observations if o.technique_name == tech_name and o.event == event]
        from collections import Counter

        event_counts = dict(Counter(o.event_status for o in cell_obs))
        if n == 0 and n_skip > 0:
            summary["results"][tech_name][event] = {
                "event_status_counts": event_counts,
                "event_kind": cell_obs[0].event_kind,
                "skipped": True,
                "skip_count": n_skip,
                "trials": 0,
                "mean_recovery_rate": None,
                "ci_lower": None,
                "ci_upper": None,
                "latex": "SKIP",
            }
        else:
            mean_rr = float(np.mean(rates))
            # Percentile bootstrap 95% CI on the mean recovery rate
            if n >= 2:
                boot_means = [
                    float(np.mean(rng.choice(rates, size=n, replace=True))) for _ in range(1000)
                ]
                ci_lower = float(np.percentile(boot_means, 2.5))
                ci_upper = float(np.percentile(boot_means, 97.5))
            else:
                ci_lower = ci_upper = None
            full_recoveries = sum(o.survived is True for o in cell_obs)
            summary["results"][tech_name][event] = {
                "event_status_counts": event_counts,
                "event_kind": cell_obs[0].event_kind,
                "skipped": False,
                "skip_count": n_skip,
                "trials": n,
                "mean_recovery_rate": round(mean_rr, 4),
                "full_recoveries": full_recoveries,
                "ci_lower": round(ci_lower, 4) if ci_lower is not None else None,
                "ci_upper": round(ci_upper, 4) if ci_upper is not None else None,
                "full_recovery_ci_lower": _wilson_ci_for_paper(full_recoveries, n)[0],
                "full_recovery_ci_upper": _wilson_ci_for_paper(full_recoveries, n)[1],
                "latex": (
                    f"{mean_rr:.1%} "
                    + (
                        f"[{ci_lower:.1%}–{ci_upper:.1%}] "
                        if ci_lower is not None
                        else "[CI unavailable] "
                    )
                    + f"({full_recoveries}/{n} perfect)"
                ),
            }

    out_path = config.results_raw_dir / "E2_stability_consolidated.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2))
    logger.info("E2 results saved to %s", out_path)

    return summary


def _run_single_stability_trial(
    TClass,
    event: str,
    trial: int,
    seed: int,
    probe: bytes,
    probe_sha: str,
    config: ExperimentConfig,
    use_real_images: bool,
) -> StabilityObservation:
    """Only score recovery after a successfully executed, identified event."""
    import platform
    import tempfile

    t0 = time.monotonic()
    obs = StabilityObservation(
        TClass.name,
        event,
        trial,
        SKIP,
        SKIP,
        probe_sha,
        "",
        "",
        "",
        None,
        0.0,
        event_kind="image_truncation_proxy" if event == "power_loss_sim" else event,
    )
    img_path = trunc_path = None
    mnt = loop = None
    try:
        if event not in {"fsck_f2fs", "power_loss_sim", "mount_umount", "gc_trigger"}:
            obs.error = f"Unknown event: {event}"
            return obs
        if not use_real_images:
            obs.event_output = "SKIP: synthetic images do not validate native filesystem events"
            return obs
        if event in {"mount_umount", "gc_trigger"} and platform.system() != "Linux":
            obs.event_output = "SKIP: requires Linux mount capability"
            return obs
        factory = RealImageFactory if use_real_images else MockImageFactory
        img_path = factory(config.images_dir).create(size_mb=64, seed=seed, index=trial)
        with F2FSImage(
            img_path, writable=True, seed=seed, lab_copy=True, allow_structural_change=True
        ) as img:
            technique = make_technique(img, TClass, seed=seed)
            if technique.capacity() <= 4:
                obs.event_output = "SKIP: no applicable validated carrier for the probe"
                return obs
            technique.write(probe)
        with F2FSImage(img_path, writable=False, seed=seed) as img:
            if make_technique(img, TClass, seed=seed).read() != probe:
                raise ValueError("Probe did not round-trip before event")
            obs.image_sha256_pre_event = img.sha256
        recovery_path = img_path
        if event in {"fsck_f2fs", "power_loss_sim"}:
            if event == "power_loss_sim":
                trunc_path = simulate_power_loss(
                    img_path, max(10, int(img_path.stat().st_size // 4096 * 0.90))
                )
                recovery_path = trunc_path
                # Recovery reads require the experiment's out-of-band original-byte
                # record. The detector itself never consumes this record.
                import shutil

                for record in img_path.parent.glob(img_path.name + ".f2af-*.json"):
                    shutil.copyfile(
                        record,
                        trunc_path.with_name(trunc_path.name + record.name[len(img_path.name) :]),
                    )
                obs.event_output = (
                    "Image truncation to 90% then fsck; a truncation proxy, not power loss.\n"
                )
            cmd = ["fsck.f2fs", "-f", str(recovery_path)]
            try:
                completed = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except FileNotFoundError as exc:
                obs.error = str(exc)
                return obs
            except subprocess.TimeoutExpired as exc:
                obs.event_executed = True
                obs.event_status = "timeout"
                obs.error = str(exc)
                return obs
            obs.event_executed = True
            obs.event_returncode = completed.returncode
            obs.event_output += completed.stdout + completed.stderr
            if completed.returncode != 0 or "[Fail]" in obs.event_output:
                obs.event_status = "failed"
                obs.error = f"fsck.f2fs returned {completed.returncode} or reported failed checks; recovery not scored"
                return obs
        else:
            mnt = Path(tempfile.mkdtemp(prefix="f2af-stability-"))
            # A failed mount still represents an attempted native event.
            obs.event_executed = True
            loop = mount_image(img_path, mnt)
            if event == "gc_trigger":
                # A sysfs write only requests GC; it does not prove GC occurred.
                requested = trigger_gc(loop)
                obs.event_status = "unverified" if requested else "unavailable"
                obs.event_output = (
                    "GC request submitted; collection execution not verified"
                    if requested
                    else "GC request unavailable"
                )
                return obs
            umount_image(loop, mnt)
            loop = None
        obs.event_status = "completed"
        try:
            with F2FSImage(recovery_path, writable=False, seed=seed) as img:
                recovered = make_technique(img, TClass, seed=seed).read()
            obs.recovery_rate = _byte_recovery_rate(recovered, probe)
            obs.survived = recovered == probe
            obs.payload_sha256_after = hashlib.sha256(recovered).hexdigest()
        except Exception as exc:
            obs.recovery_rate = 0.0
            obs.survived = False
            obs.error = f"Read after completed event failed: {type(exc).__name__}: {exc}"
    except Exception as exc:
        obs.event_status = "failed" if obs.event_executed else "unavailable"
        obs.error = f"{type(exc).__name__}: {exc}"
    finally:
        if loop is not None:
            try:
                umount_image(loop, mnt)
            except Exception as exc:
                obs.error = (obs.error or "") + f"; cleanup failed: {exc}"
        if mnt is not None:
            try:
                mnt.rmdir()
            except OSError:
                pass
        for path in (trunc_path, img_path):
            if path is not None:
                _remove_trial_image(path)
        obs.elapsed_s = time.monotonic() - t0
    return obs
