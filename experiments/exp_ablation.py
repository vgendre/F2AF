"""E4 implementation probes with restricted interpretation.

The encryption probe uses scan-level decisions, unlike targeted E3 scoring.
Payload-size trials write the requested bytes and verify exact recovery.
Filesystem occupancy conditions are unavailable until independently verified. The cryptographic-envelope overhead is a format calculation.
Historical results from unmanipulated conditions do not establish causal effects.
"""

from __future__ import annotations

import json
import logging

from f2af.analysis.detector import (
    EntropyAnomalyDetector,
    F2FSStructuralConsistencyDetector,
)
from f2af.crypto.engine import encrypt
from f2af.crypto.engine import overhead as crypto_overhead
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES
from f2af.techniques.base import FRAME_HEADER_LEN
from f2af.techniques.selection import make_technique

from .config import ExperimentConfig
from .exp_capacity import _remove_trial_image
from .image_factory import select_factory

logger = logging.getLogger(__name__)

PASSPHRASE = "f2af_ablation_experiment_2025"


def run_ablation_experiment(
    config: ExperimentConfig,
    dry_run: bool = False,
) -> dict:
    """
    Run Experiment E4: four ablation dimensions.

    Returns
    -------
    dict
        Results from all four ablation sub-experiments.
    """
    results = {
        "experiment_id": "E4_ablation",
        "A4_1_encryption": _ablation_encryption(config, dry_run),
        "A4_2_payload_size": _ablation_payload_size(config, dry_run),
        "A4_3_fill_level": _ablation_fill_level(config, dry_run),
        "A4_4_meta_steganography": _ablation_meta_steg(config),
    }

    out = config.results_raw_dir / "E4_ablation_consolidated.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2))
    logger.info("E4 results saved to %s", out)
    return results


def _ablation_encryption(config: ExperimentConfig, dry_run: bool) -> dict:
    """Compare scan decisions at equal encoded payload length (75% payload capacity)."""
    import random

    n = 3 if dry_run else config.n_detection_images
    fill_ratio = 0.75
    factory = select_factory(
        config.images_dir,
        backend=config.storage_backend,
        pendrive_mountpoint=config.pendrive_mountpoint,
    )
    results = {"unencrypted": {}, "encrypted": {}}
    for TClass in ALL_TECHNIQUES:
        for payload_type in ("unencrypted", "encrypted"):
            observations = []
            for i in range(n):
                seed = config.seed_base + i
                path = None
                obs = {
                    "trial": i,
                    "seed": seed,
                    "status": "error",
                    "error": None,
                    "encoded_payload_bytes": None,
                    "framed_bytes": None,
                    "entropy_detected": None,
                    "structural_detected": None,
                }
                try:
                    path = factory.create(64, seed, i)
                    with F2FSImage(path, writable=False, seed=seed) as img:
                        cap = make_technique(img, TClass, seed=seed).capacity()
                    target = int(max(0, cap - FRAME_HEADER_LEN) * fill_ratio)
                    if target <= crypto_overhead():
                        obs["status"] = (
                            "not_applicable" if cap <= FRAME_HEADER_LEN else "insufficient_capacity"
                        )
                    else:
                        # Both arms occupy exactly the same number of bytes on disk.
                        data = (
                            encrypt(
                                random.Random(seed).randbytes(target - crypto_overhead()),
                                PASSPHRASE,
                            )
                            if payload_type == "encrypted"
                            else bytes(0x41 + j % 26 for j in range(target))
                        )
                        obs["encoded_payload_bytes"] = len(data)
                        obs["framed_bytes"] = len(data) + FRAME_HEADER_LEN
                        with F2FSImage(
                            path,
                            writable=True,
                            seed=seed,
                            lab_copy=True,
                            allow_structural_change=True,
                        ) as img:
                            obs["bytes_written"] = make_technique(img, TClass, seed=seed).write(
                                data
                            )
                        with F2FSImage(path, writable=False, seed=seed) as img:
                            if make_technique(img, TClass, seed=seed).read() != data:
                                raise ValueError("Payload readback mismatch")
                            obs["entropy_detected"] = any(
                                r.is_anomalous for r in EntropyAnomalyDetector(img).scan_all()
                            )
                            obs["structural_detected"] = any(
                                r.is_anomalous
                                for r in F2FSStructuralConsistencyDetector(img).scan_all()
                            )
                        obs["status"] = "ok"
                except Exception as exc:
                    obs["error"] = f"{type(exc).__name__}: {exc}"
                finally:
                    if path is not None:
                        _remove_trial_image(path)
                observations.append(obs)
            valid = [o for o in observations if o["status"] == "ok"]
            results[payload_type][TClass.name] = {
                "entropy_detection_rate": sum(o["entropy_detected"] for o in valid) / len(valid)
                if valid
                else None,
                "structural_detection_rate": sum(o["structural_detected"] for o in valid)
                / len(valid)
                if valid
                else None,
                "fill_ratio": fill_ratio,
                "n": len(valid),
                "n_attempted": n,
                "observations": observations,
            }
    results["note"] = (
        "Scan-level decisions at equal encoded length. Results describe the chosen "
        "alphabetic plaintext and random encrypted payload distributions; they do not isolate "
        "encryption from all plaintext content effects or establish targeted detection."
    )
    return results


def _ablation_payload_size(config: ExperimentConfig, dry_run: bool) -> dict:
    """Write and exactly recover each requested payload size on fresh images."""
    import random

    n = 2 if dry_run else config.n_detection_images
    factory = select_factory(
        config.images_dir,
        backend=config.storage_backend,
        pendrive_mountpoint=config.pendrive_mountpoint,
    )
    results = {}
    for TClass in ALL_TECHNIQUES:
        results[TClass.name] = {}
        for size_b in config.ablation_payload_sizes_bytes:
            observations = []
            for i in range(n):
                seed = config.seed_base + i
                img_path = None
                obs = {
                    "trial": i,
                    "seed": seed,
                    "requested_payload_bytes": size_b,
                    "framed_bytes": size_b + FRAME_HEADER_LEN,
                    "capacity_bytes": None,
                    "bytes_written": 0,
                    "recovered_bytes": 0,
                    "write_success": False,
                    "status": "error",
                    "error": None,
                }
                try:
                    img_path = factory.create(64, seed, i)
                    with F2FSImage(img_path, writable=False, seed=seed) as img:
                        cap = make_technique(img, TClass, seed=seed).capacity()
                    obs["capacity_bytes"] = cap
                    if size_b <= 0 or size_b + FRAME_HEADER_LEN > cap:
                        obs["status"] = (
                            "not_applicable"
                            if cap <= FRAME_HEADER_LEN
                            else "insufficient_capacity"
                            if size_b > 0
                            else "invalid_size"
                        )
                    else:
                        payload = random.Random(seed).randbytes(size_b)
                        with F2FSImage(
                            img_path,
                            writable=True,
                            seed=seed,
                            lab_copy=True,
                            allow_structural_change=True,
                        ) as img:
                            obs["bytes_written"] = make_technique(img, TClass, seed=seed).write(
                                payload
                            )
                        with F2FSImage(img_path, writable=False, seed=seed) as img:
                            recovered = make_technique(img, TClass, seed=seed).read()
                        obs["recovered_bytes"] = len(recovered)
                        obs["write_success"] = recovered == payload
                        obs["status"] = "ok" if obs["write_success"] else "readback_mismatch"
                except Exception as exc:
                    obs["error"] = f"{type(exc).__name__}: {exc}"
                finally:
                    if img_path is not None:
                        _remove_trial_image(img_path)
                observations.append(obs)
            capacities = [
                o["capacity_bytes"] for o in observations if o["capacity_bytes"] is not None
            ]
            results[TClass.name][str(size_b)] = {
                "capacities": capacities,
                "mean": sum(capacities) / len(capacities) if capacities else None,
                "observations": observations,
                "n_attempted": n,
                "n_successful": sum(o["write_success"] for o in observations),
            }
    results["interpretation"] = (
        "Requested payload sizes are written and exactly read back; capacity includes framing."
    )
    return results


def _ablation_fill_level(config: ExperimentConfig, dry_run: bool) -> dict:
    """No occupancy measurement until fill is both manipulated and verified."""
    reason = "Controlled filesystem occupancy creation and verification are not implemented."
    return {
        **{
            T.name: {
                f"{pct}pct": {
                    "status": "unavailable",
                    "requested_fill_pct": pct,
                    "verified_fill_pct": None,
                    "capacities": [],
                    "mean": None,
                    "n": 0,
                    "reason": reason,
                }
                for pct in config.ablation_fill_levels_pct
            }
            for T in ALL_TECHNIQUES
        },
        "note": reason,
    }


def _ablation_meta_steg(config: ExperimentConfig) -> dict:
    """
    A4.4: Quantify meta-steganography overhead.

    Meta-steganography hides the technique metadata in a second technique
    instance. The overhead is exactly the AES-GCM wire format header.
    """
    overhead_bytes = crypto_overhead()
    metadata_example = json.dumps(
        {
            "technique": "NATManipulation",
            "version": "1.0.0",
            "payload_len": 128,
        }
    ).encode()
    metadata_encrypted_len = overhead_bytes + len(metadata_example)

    return {
        "implemented": False,
        "measurement_kind": "format_calculation",
        "crypto_overhead_bytes": overhead_bytes,
        "framing_overhead_bytes": FRAME_HEADER_LEN,
        "example_metadata_framed_bytes": metadata_encrypted_len + FRAME_HEADER_LEN,
        "example_metadata_len_bytes": len(metadata_example),
        "example_metadata_encrypted_len_bytes": metadata_encrypted_len,
        "interpretation": (
            f"Meta-steganography adds {overhead_bytes} bytes overhead "
            f"(AES-GCM: 16 salt + 12 nonce + 16 tag) per hide operation. "
            f"For typical metadata (~{len(metadata_example)} bytes), "
            f"encoded metadata = {metadata_encrypted_len} bytes plus "
            f"{FRAME_HEADER_LEN} framing bytes. Feasibility depends on measured carrier capacity."
        ),
        "limitation": (
            "Meta-steganography is currently designed but requires manual "
            "configuration (pass a second technique instance to write metadata). "
            "Auto-invocation via --meta-technique CLI flag is not yet implemented."
        ),
    }
