"""E3: controlled carrier-region detection evaluation.

Three internal detectors, six carriers, four payload classes and four payload
fill ratios are evaluated. These ratios describe carrier payload use, not
filesystem occupancy. Outcomes depend on scan scope, thresholds and generator.
External-tool failures are inconclusive and excluded from internal metrics.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import tempfile
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np

from f2af.analysis.detector import (
    ALL_DETECTOR_CLASSES,
    ScanStatus,
    TSKIntegrationDetector,
)
from f2af.crypto.engine import encrypt, overhead
from f2af.parser.image import F2FSImage
from f2af.techniques import ALL_TECHNIQUES
from f2af.techniques.base import FRAME_HEADER_LEN
from f2af.techniques.selection import make_technique

from .config import ExperimentConfig
from .environment import capture as capture_env
from .exp_capacity import _capture_transaction, _remove_trial_image, _unplanned_changed_bytes
from .image_factory import select_factory

logger = logging.getLogger(__name__)

DETECTORS = [cls.name for cls in ALL_DETECTOR_CLASSES]

PAYLOAD_TYPES = ["unencrypted", "aes256gcm", "low_entropy_text", "sparse"]
PASSPHRASE = "f2af_detection_experiment_2025"

# Payload fill ratios: loop over these for a rigorous multi-level study.
E3_FILL_RATIOS = [0.25, 0.50, 0.75, 1.00]
E3_FILL_RATIO = 0.75  # kept for backward-compat and single-pass use
E3_MAX_PAYLOAD_B = 32 * 1024  # cap at 32 KiB to keep experiment fast

# Maps each hiding technique to the specific metadata regions it writes to.
# Detection is evaluated only against those regions — unrelated region anomalies
# are excluded from TP/FP counts. This prevents compound false-positive inflation
# caused by using any() over all 6 checks when many are irrelevant to the technique.
TECHNIQUE_REGION_MAP: dict[str, set[str]] = {
    "NAT Manipulation": {"NAT_null_entries", "NAT_null_ino_fields", "NAT_slack"},
    "Checkpoint Abuse": {"checkpoint_reserved"},
    "SIT Slack": {"SIT_padding", "SIT_slack"},
    "Orphan Inode Misuse": {"orphan_slots", "orphan_inode_block"},
    "Node Page Slack": {"node_page_iaddr", "node_page_iaddr_structural"},
    "Segment Hiding": {"segment_block_framing"},
}


# Deterministic pseudorandom payload distribution; detection is an observed outcome.
def _make_plaintext_payload(n_bytes: int, seed: int = 0) -> bytes:
    """Return n_bytes of deterministic high-entropy pseudo-random bytes."""
    chunks = []
    h = hashlib.sha256(f"f2af_e3_payload_seed_{seed}".encode())
    while sum(len(c) for c in chunks) < n_bytes:
        chunks.append(h.digest())
        h = hashlib.sha256(h.digest())
    return b"".join(chunks)[:n_bytes]


def _make_encrypted_payload(target_bytes: int, seed: int = 0) -> bytes:
    """Fit the complete authenticated envelope without truncating ciphertext."""
    if target_bytes <= overhead():
        raise ValueError("Carrier fill budget cannot hold the cryptographic envelope")
    return encrypt(_make_plaintext_payload(target_bytes - overhead(), seed), PASSPHRASE)


def _make_low_entropy_text_payload(n_bytes: int, seed: int = 0) -> bytes:
    """
    Return n_bytes of realistic low-entropy ASCII text (~4.5 bits/byte).

    Simulates a hidden text file (e.g. credentials, notes).
    Tests detector responses to structured ASCII content at each fill level.
    """
    sentences = [
        "The quick brown fox jumps over the lazy dog. ",
        "Forensic analysis of F2FS reveals hidden metadata regions. ",
        "Anti-forensic techniques exploit structural slack in flash storage. ",
        "This payload simulates realistic low-entropy covert content. ",
        "Password: s3cr3t_f2af_2026. Server: 192.168.1.100. Port: 8080. ",
    ]
    pattern = "".join(sentences).encode("ascii")
    result = (pattern * (n_bytes // len(pattern) + 1))[:n_bytes]
    return result


def _make_sparse_payload(n_bytes: int, seed: int = 0, density: float = 0.02) -> bytes:
    """
    Return n_bytes where only ~density fraction of bytes are non-zero (~0.2 bits/byte).

    This deliberately zero-heavy synthetic distribution probes detector behavior
    on sparse content; it does not model all compressed data or predict evasion.
    """
    import random

    rng = random.Random(seed ^ 0xDEADBEEF)
    data = bytearray(n_bytes)
    n_nonzero = max(1, int(n_bytes * density))
    positions = rng.sample(range(n_bytes), min(n_nonzero, n_bytes))
    for pos in positions:
        data[pos] = rng.randint(1, 255)
    return bytes(data)


@dataclass
class DetectionObservation:
    """Single detection trial result (artifact OR clean image)."""

    technique_name: str
    detector_name: str
    payload_type: str  # "unencrypted" | "aes256gcm" | "clean_baseline"
    image_index: int
    is_anomalous: bool | str
    confidence: float
    evidence: str
    elapsed_s: float
    fill_ratio: float = 0.75  # payload fill ratio used for this observation
    scoring_scope: str = "targeted_carrier"
    inconclusive_regions: int = 0
    regions_examined: int = 0
    matched_regions: tuple[str, ...] = ()
    image_sha256: str = ""

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


def _compute_detection_metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    """
    Compute standard binary classification metrics from confusion matrix counts.

    Metrics follow DFRWS / IEEE TIFS evaluation conventions:
      TPR (True Positive Rate / Recall / Sensitivity): TP / (TP + FN)
      FPR (False Positive Rate / Fall-out):            FP / (FP + TN)
      Precision (Positive Predictive Value):           TP / (TP + FP)
      F1-score (harmonic mean of precision + recall):  2TP / (2TP + FP + FN)
      Specificity (True Negative Rate):                TN / (TN + FP)
      Balanced Accuracy:                               (TPR + TNR) / 2
      MCC (Matthews Correlation Coefficient):          (TP·TN − FP·FN) /
                                                       √((TP+FP)(TP+FN)(TN+FP)(TN+FN))

    MCC ranges from −1 (inverse prediction) through 0 (random) to +1 (perfect).
    The denominator guard fires when all predictions are the same class
    (e.g. D1 on T2 stale-pack: all FN, TN+FP = 0) — MCC is set to 0.0 in
    that degenerate case, consistent with the standard MCC convention.

    A detector with TPR=1.0, FPR=0.0, MCC=1.0 achieves perfect discrimination.
    TPR=0 is meaningful only when the tool successfully processed the test images.
    """
    import math

    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) > 0 else 0.0
    tnr = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    balanced_acc = (tpr + tnr) / 2
    mcc_denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / mcc_denom if mcc_denom > 0 else 0.0
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "TPR": round(tpr, 4),
        "FPR": round(fpr, 4),
        "Precision": round(precision, 4),
        "Recall": round(tpr, 4),  # Recall = TPR
        "F1": round(f1, 4),
        "Specificity": round(tnr, 4),
        "BalancedAcc": round(balanced_acc, 4),
        "MCC": round(mcc, 4),
        "RiskScore": None,
        "DetectionProb": None,
        "probability_note": "Detector confidence is not calibrated as a detection or risk probability.",
        "precision_note": "Precision depends on the designed artifact/control balance and is not a population predictive value.",
        "n_artifact": tp + fn,
        "n_clean": fp + tn,
    }


def _estimate_auc_from_confidence(
    artifact_confidences: list[float],
    clean_confidences: list[float],
) -> float:
    """
    Estimate AUC-ROC using the Wilcoxon-Mann-Whitney statistic.

    AUC = P(score_artifact > score_clean) for randomly chosen positive
    and negative samples.  This is the non-parametric AUC estimator
    (Hanley & McNeil 1982; Mason & Graham 2002).

    For a perfect detector: AUC = 1.0.
    For a random detector:  AUC = 0.5.
    An unexecuted or inconclusive external probe has no scored AUC.
    """
    if not artifact_confidences or not clean_confidences:
        return float("nan")

    pos = np.array(artifact_confidences, dtype=float)
    neg = np.array(clean_confidences, dtype=float)

    # AUC = fraction of (pos, neg) pairs where pos > neg
    n_concordant = int(np.sum((pos[:, None] > neg[None, :]).astype(int)))
    n_tied = int(np.sum((pos[:, None] == neg[None, :]).astype(int)))
    total = len(pos) * len(neg)
    return round((n_concordant + 0.5 * n_tied) / total, 4)


def run_detection_experiment(
    config: ExperimentConfig,
    dry_run: bool = False,
) -> dict:
    """
    Run Experiment E3: detection resistance evaluation with full metrics.

    Parameters
    ----------
    config : ExperimentConfig
    dry_run : bool
        If True, use 3 images per cell instead of 20.

    Returns
    -------
    dict
        Per-detector/technique/payload-type metrics:
        TPR, FPR, Precision, Recall, F1, AUC-ROC, confusion matrix.
    """
    env = capture_env(
        seed=config.seed_base, experiment_id="E3_detection", storage_backend=config.storage_backend
    )
    n_images = 3 if dry_run else config.n_detection_images
    n_clean = 3 if dry_run else config.n_clean_images_for_fpr
    artifact_observations: list[DetectionObservation] = []
    clean_observations: list[DetectionObservation] = []
    cases: list[dict] = []
    boundary_cases: list[dict] = []
    boundary_seeds = set()
    factory = select_factory(
        config.images_dir,
        backend=config.storage_backend,
        pendrive_mountpoint=config.pendrive_mountpoint,
    )
    env.storage_backend = getattr(factory, "BACKEND", config.storage_backend)

    for fill_ratio in E3_FILL_RATIOS:
        for TClass in ALL_TECHNIQUES:
            for payload_type in PAYLOAD_TYPES:
                for idx in range(n_images):
                    seed = config.seed_base + idx
                    case = {
                        "technique": TClass.name,
                        "payload_type": payload_type,
                        "fill_ratio_requested": fill_ratio,
                        "image_index": idx,
                        "seed": seed,
                        "status": "not_evaluated",
                        "readback_verified_after_reopen": False,
                    }
                    img_path = before_path = None
                    try:
                        img_path = factory.create(size_mb=64, seed=seed, index=idx)
                        provenance_path = img_path.with_suffix(".provenance.json")
                        if provenance_path.exists():
                            case["image_provenance"] = json.loads(provenance_path.read_text())
                        if idx not in boundary_seeds:
                            boundary_cases.extend(
                                _run_boundary_cases(
                                    img_path, case.get("image_provenance"), idx, seed, config
                                )
                            )
                            boundary_seeds.add(idx)
                        with F2FSImage(
                            img_path,
                            writable=True,
                            seed=seed,
                            lab_copy=True,
                            allow_structural_change=True,
                        ) as img:
                            case["pre_sha256"] = img.sha256
                            t = make_technique(img, TClass, seed=seed)
                            cap = t.capacity()
                            case["nominal_capacity_bytes"] = cap
                            if hasattr(t, "plan"):
                                full_plan = t.plan().to_dict()
                                case["carrier_plan"] = {
                                    k: v for k, v in full_plan.items() if k != "ranges"
                                }
                                case["carrier_plan"]["range_count"] = len(full_plan["ranges"])
                            if cap <= FRAME_HEADER_LEN:
                                case["status"] = "not_applicable"
                                raise ValueError(
                                    "No validated carrier bytes available for a framed payload"
                                )
                            target = min(
                                int((cap - FRAME_HEADER_LEN) * fill_ratio), E3_MAX_PAYLOAD_B
                            )
                            if target < 8:
                                raise ValueError("Requested payload budget is below 8 bytes")
                            if payload_type == "unencrypted":
                                payload = _make_plaintext_payload(target, seed)
                            elif payload_type == "low_entropy_text":
                                payload = _make_low_entropy_text_payload(target, seed)
                            elif payload_type == "sparse":
                                payload = _make_sparse_payload(target, seed)
                            else:
                                payload = _make_encrypted_payload(target, seed)
                            case["payload_bytes_requested"] = len(payload)
                            case["framed_bytes"] = len(payload) + FRAME_HEADER_LEN
                            case["effective_payload_fill_ratio"] = len(payload) / (
                                cap - FRAME_HEADER_LEN
                            )
                            case["payload_sha256"] = hashlib.sha256(payload).hexdigest()
                            if hasattr(t, "plan"):
                                with tempfile.NamedTemporaryFile(
                                    dir=config.images_dir, suffix=".baseline.img", delete=False
                                ) as baseline:
                                    before_path = Path(baseline.name)
                                shutil.copyfile(img_path, before_path)
                            case["write_return_bytes"] = t.write(payload)
                        # Reopen the actual image: an in-memory readback cannot
                        # establish persisted artifact ground truth.
                        with F2FSImage(img_path, writable=False, seed=seed) as img:
                            case["post_sha256"] = img.sha256
                            archive_path = config.results_raw_dir / (
                                f"E3_transaction_{TClass.__name__}_{payload_type}_fill{int(fill_ratio * 100):03d}_{idx:03d}.json.gz"
                            )
                            case["mutation"] = _capture_transaction(img_path, archive_path)
                            if case["mutation"] is not None:
                                mutation = case["mutation"]
                                case["unplanned_changed_bytes"] = _unplanned_changed_bytes(
                                    before_path,
                                    img_path,
                                    [(part[0], part[1]) for part in mutation["segments"]],
                                )
                                case["containment_verified"] = (
                                    case["unplanned_changed_bytes"] == 0
                                    and mutation["pre_sha256"] == case["pre_sha256"]
                                    and mutation["post_sha256"] == case["post_sha256"]
                                )
                                if not case["containment_verified"]:
                                    raise ValueError(
                                        "Mutation exceeded recorded ranges or image hashes differ"
                                    )
                            recovered = make_technique(img, TClass, seed=seed).read()
                            case["recovered_bytes"] = len(recovered)
                            case["recovered_sha256"] = hashlib.sha256(recovered).hexdigest()
                            case["readback_verified_after_reopen"] = recovered == payload
                            if recovered != payload:
                                raise ValueError(
                                    "Carrier payload read-back mismatch after reopening image"
                                )
                            case["payload_bytes_written"] = len(payload)
                            _run_detectors_on_image(
                                img,
                                img_path,
                                TClass.name,
                                payload_type,
                                idx,
                                artifact_observations,
                                fill_ratio,
                            )
                        case["status"] = "scanned"
                    except Exception as exc:
                        case["reason"] = str(exc)
                        logger.warning("E3 case not evaluated: %s", case)
                    finally:
                        cases.append(case)
                        if before_path is not None:
                            before_path.unlink(missing_ok=True)
                        if img_path is not None:
                            _remove_trial_image(img_path)

    for idx in range(n_clean):
        seed = config.seed_base + idx + 10000
        case = {
            "technique": "__clean__",
            "image_index": idx,
            "seed": seed,
            "status": "not_evaluated",
        }
        img_path = None
        try:
            img_path = factory.create(size_mb=64, seed=seed, index=idx)
            with F2FSImage(img_path, writable=False, seed=seed) as img:
                case["image_sha256"] = img.sha256
                _run_detectors_on_image(
                    img, img_path, "__clean__", "clean_baseline", idx, clean_observations
                )
            case["status"] = "scanned"
        except Exception as exc:
            case["reason"] = str(exc)
        finally:
            cases.append(case)
            if img_path is not None:
                _remove_trial_image(img_path)

    summary = _aggregate_metrics(
        artifact_observations, clean_observations, env, n_images, E3_FILL_RATIOS
    )
    summary["n_clean_images"] = sum(
        c["technique"] == "__clean__" and c["status"] == "scanned" for c in cases
    )
    summary["n_artifact_images_per_cell_planned"] = n_images
    summary["n_clean_images_planned"] = n_clean
    summary["case_records"] = cases
    for idx in range(n_images):
        if idx not in boundary_seeds:
            boundary_cases.extend(
                _run_boundary_cases(None, None, idx, config.seed_base + idx, config)
            )
    summary["boundary_cases"] = _summarize_boundaries(boundary_cases, n_images)
    summary["coverage"]["cases_planned"] = len(cases)
    summary["coverage"]["cases_not_evaluated"] = sum(c["status"] != "scanned" for c in cases)
    out = config.results_raw_dir / "E3_detection_consolidated.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, default=str, allow_nan=False))
    return summary


def _run_detectors_on_image(
    img: F2FSImage,
    img_path: Path,
    technique_name: str,
    payload_type: str,
    idx: int,
    observations: list[DetectionObservation],
    fill_ratio: float = 0.75,
) -> None:
    """Keep scan-level decisions distinct from carrier-matched decisions.

    A positive result is decisive even with incomplete coverage. A negative
    result requires every returned result in that scope to be decisive.
    """
    for DetClass in ALL_DETECTOR_CLASSES:
        t0 = time.monotonic()
        error = None
        results = []
        try:
            detector = DetClass(img_path) if DetClass is TSKIntegrationDetector else DetClass(img)
            results = detector.scan_all()
        except Exception as exc:
            error = f"detector-crash: {type(exc).__name__}: {exc}"

        def append_scope(tech, scope, selected):
            valid = [
                r
                for r in selected
                if r.payload_type_detected != "SKIP" and r.status is not ScanStatus.INCONCLUSIVE
            ]
            flagged = [r for r in valid if r.is_anomalous]
            missing = len(selected) - len(valid)
            decision = True if flagged else (False if selected and not missing else "SKIP")
            evidence = error or "; ".join(r.evidence[:120] for r in selected)
            observations.append(
                DetectionObservation(
                    technique_name=tech,
                    detector_name=DetClass.name,
                    payload_type=payload_type,
                    image_index=idx,
                    is_anomalous=decision,
                    confidence=float(max((r.confidence for r in valid), default=0.0)),
                    evidence=evidence or "No decisive result within scan scope",
                    elapsed_s=time.monotonic() - t0,
                    fill_ratio=fill_ratio,
                    scoring_scope=scope,
                    inconclusive_regions=missing,
                    regions_examined=len(selected),
                    matched_regions=tuple(r.target_region for r in selected),
                    image_sha256=getattr(img, "sha256", ""),
                )
            )

        if technique_name == "__clean__":
            append_scope("__clean__", "whole_image", results)
            targets = TECHNIQUE_REGION_MAP.items()
        else:
            targets = [(technique_name, TECHNIQUE_REGION_MAP.get(technique_name, set()))]
        for tech, regions in targets:
            # Native D2 evaluates the filesystem as a whole; retain its explicit
            # scope rather than pretending this is localized carrier evidence.
            selected = [
                r
                for r in results
                if r.target_region in regions or r.target_region == "filesystem_state"
            ]
            append_scope(tech, "targeted_carrier", selected)
        if technique_name != "__clean__":
            append_scope(technique_name, "whole_image", results)


def _unique_observations(observations):
    """Each image contributes once within a fixed detector/scope/condition."""
    unique = {}
    for obs in observations:
        key = obs.image_index
        previous = unique.get(key)
        if previous is not None and (
            previous.is_anomalous != obs.is_anomalous or previous.confidence != obs.confidence
        ):
            raise ValueError(f"Conflicting repeated observations for image {key}")
        unique[key] = obs
    return list(unique.values())


def _wilson_interval(successes, n):
    """Two-sided 95% Wilson interval; no observation means no interval."""
    import math

    if not n:
        return None, None
    z = 1.959963984540054
    p = successes / n
    divisor = 1 + z * z / n
    center = (p + z * z / (2 * n)) / divisor
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / divisor
    return max(0.0, center - margin), min(1.0, center + margin)


def _cell_metrics(artifacts, controls, fill_ratio, scope):
    artifacts = _unique_observations(artifacts)
    controls = _unique_observations(controls)
    tp = sum(o.is_anomalous is True for o in artifacts)
    fp = sum(o.is_anomalous is True for o in controls)
    metrics = _compute_detection_metrics(tp, fp, len(artifacts) - tp, len(controls) - fp)
    if not controls:
        for key in ("FPR", "Precision", "F1", "Specificity", "BalancedAcc", "MCC"):
            metrics[key] = None
    auc = _estimate_auc_from_confidence(
        [o.confidence for o in artifacts], [o.confidence for o in controls]
    )
    metrics.update(
        {
            "AUC_ROC": auc if controls else None,
            "AUC_ROC_wmw": auc if controls else None,
            "TPR_ci_lower": _wilson_interval(tp, len(artifacts))[0],
            "TPR_ci_upper": _wilson_interval(tp, len(artifacts))[1],
            "FPR_ci_lower": _wilson_interval(fp, len(controls))[0],
            "FPR_ci_upper": _wilson_interval(fp, len(controls))[1],
            "ci_method": "95% Wilson; distinct generated image indices within this condition",
            "clean_controls_reused": True,
            "fill_ratio": fill_ratio,
            "scoring_scope": scope,
            "effective_region_scope": "whole_filesystem_consistency"
            if any("filesystem_state" in o.matched_regions for o in artifacts + controls)
            else scope,
        }
    )
    return metrics


def _aggregate_metrics(artifact_obs, clean_obs, env, n_images, fill_ratios=None) -> dict:
    """Report condition-specific counts; shared controls never add independent n."""
    fill_ratios = [E3_FILL_RATIO] if fill_ratios is None else fill_ratios
    detector_names = list(
        dict.fromkeys(DETECTORS + [o.detector_name for o in artifact_obs + clean_obs])
    )
    controls = defaultdict(list)
    for obs in clean_obs:
        # Legacy callers used the default scope for __clean__ observations.
        scope = "whole_image" if obs.technique_name == "__clean__" else obs.scoring_scope
        if obs.is_anomalous != "SKIP":
            controls[(obs.detector_name, obs.technique_name, scope)].append(obs)
    for key in controls:
        controls[key] = _unique_observations(controls[key])
    grouped = defaultdict(list)
    for obs in artifact_obs:
        if obs.is_anomalous != "SKIP":
            grouped[
                (
                    obs.detector_name,
                    obs.technique_name,
                    obs.payload_type,
                    obs.fill_ratio,
                    obs.scoring_scope,
                )
            ].append(obs)

    by_scope = {}
    for scope in ("targeted_carrier", "whole_image"):
        by_fill = {}
        for fr in fill_ratios:
            table = {det: {T.name: {} for T in ALL_TECHNIQUES} for det in detector_names}
            for (det, tech, payload_type, fill, obs_scope), rows in grouped.items():
                if fill != fr or obs_scope != scope:
                    continue
                matched = controls.get(
                    (det, "__clean__" if scope == "whole_image" else tech, scope), []
                )
                table.setdefault(det, {}).setdefault(tech, {})[payload_type] = _cell_metrics(
                    rows, matched, fr, scope
                )
            by_fill[f"fill_{int(fr * 100):03d}pct"] = table
        by_scope[scope] = by_fill
    metrics_by_fill = by_scope["targeted_carrier"]
    detector_summary = {}
    threshold_recommendations = {}
    whole_fprs = []
    for detector in detector_names:
        cells = [
            m
            for fill in metrics_by_fill.values()
            for pts in fill.get(detector, {}).values()
            for m in pts.values()
        ]
        whole_controls = controls.get((detector, "__clean__", "whole_image"), [])
        n = len(whole_controls)
        fp = sum(o.is_anomalous is True for o in whole_controls)
        fpr = fp / n if n else None
        if fpr is not None:
            whole_fprs.append(fpr)
        targeted_fprs = [
            sum(o.is_anomalous is True for o in rows) / len(rows)
            for (det, tech, scope), rows in controls.items()
            if det == detector and scope == "targeted_carrier"
        ]

        def mean(values):
            values = [v for v in values if v is not None]
            return round(float(np.mean(values)), 4) if values else None

        detector_summary[detector] = {
            "mean_TPR": mean([m["TPR"] for m in cells]),
            "mean_FPR": mean(targeted_fprs),
            "mean_F1": mean([m["F1"] for m in cells]),
            "mean_AUC": mean([m["AUC_ROC"] for m in cells]),
            "whole_image_FPR": fpr,
            "whole_image_FPR_ci_lower": _wilson_interval(fp, n)[0],
            "whole_image_FPR_ci_upper": _wilson_interval(fp, n)[1],
            "n_unique_clean_images": n,
            "summary_note": "Descriptive cell means; reused controls and generated baseline seeds are not independent replications.",
            "detects_encrypted": next(
                (
                    getattr(cls, "detects_encrypted", None)
                    for cls in ALL_DETECTOR_CLASSES
                    if cls.name == detector
                ),
                None,
            ),
            "operates_at": next(
                (
                    getattr(cls, "operates_at", None)
                    for cls in ALL_DETECTOR_CLASSES
                    if cls.name == detector
                ),
                None,
            ),
        }
        threshold_recommendations[detector] = {
            "n_clean": n,
            "fp": fp,
            "fpr": fpr,
            "fpr_upper_95_if_zero_fp": 1 - 0.05 ** (1 / n) if n and not fp else None,
            "recommendation": "Thresholds fixed before evaluation; any calibration requires separate held-out images. No threshold is selected from these outcomes.",
        }
    class_thresholds = {}
    for cls in ALL_DETECTOR_CLASSES:
        class_thresholds[cls.name] = {
            key: value
            for key, value in vars(cls).items()
            if ("THRESHOLD" in key or "ALPHA" in key) and isinstance(value, (int, float, str, bool))
        }
    return {
        "experiment_id": "E3_detection",
        "environment": env.to_dict(),
        "n_artifact_images": n_images,
        "n_clean_images": len(
            {o.image_index for o in clean_obs if o.technique_name == "__clean__"}
        ),
        "fill_ratios": fill_ratios,
        "metrics": metrics_by_fill.get(f"fill_{int(E3_FILL_RATIO * 100):03d}pct", {}),
        "metrics_by_fill": metrics_by_fill,
        "metrics_by_scope": by_scope,
        "detector_summary": detector_summary,
        "overall_clean_fpr": round(float(np.mean(whole_fprs)), 4) if whole_fprs else None,
        "overall_clean_fpr_note": "Descriptive mean of detector-specific whole-image FPRs; no pooled independent-sample interval.",
        "threshold_recommendations": threshold_recommendations,
        "detector_configuration": {
            "selection": "fixed implementation thresholds; no calibration on evaluation images",
            "class_thresholds": class_thresholds,
        },
        "lab_write_protocol": "Generated disposable file images only; native carriers use bounded transaction plans. Structural-change carriers are explicitly enabled for these lab trials, never represented as safe slack.",
        "artifact_observations": [o.to_dict() for o in artifact_obs],
        "clean_observations": [o.to_dict() for o in clean_obs],
        "coverage": {
            "artifact_observations": len(artifact_obs),
            "artifact_inconclusive": sum(o.is_anomalous == "SKIP" for o in artifact_obs),
            "clean_scan_observations": sum(o.technique_name == "__clean__" for o in clean_obs),
            "clean_scan_inconclusive": sum(
                o.technique_name == "__clean__" and o.is_anomalous == "SKIP" for o in clean_obs
            ),
        },
        "sampling": {
            "unit": "generated image within a fixed detector/scope/technique/payload/fill cell",
            "control_reuse": "The same clean image is reused across carrier, payload and fill comparisons.",
            "artifact_reuse": "Baseline seeds repeat across conditions; condition counts must not be pooled as independent images.",
            "pooled_independent_artifact_n": None,
            "inference_limit": "Wilson intervals describe generated-image sampling under within-cell independence, not real-device or population error rates.",
        },
        "scoring_protocol": "Separate whole-image and carrier-matched decisions; native filesystem_state remains explicitly whole-filesystem consistency. Missing decisive coverage is inconclusive.",
        "key_finding": "Interpret condition counts with scan coverage, generator and reused controls; no population or external-tool superiority is established.",
    }


BOUNDARY_SCENARIOS = (
    "clean",
    "benign_residual",
    "coherent_timestamp",
    "invalid_nanoseconds",
    "nat_owner_mismatch",
    "sit_allocation_mismatch",
    "truncated_acquisition",
)


def _run_boundary_cases(baseline, provenance, idx, seed, config):
    """Existing E3 boundary controls; truth is used only to construct mutations.

    Blind examination receives an image path, never source truth or offsets.
    These conditions reuse one baseline seed and cannot form a pooled sample.
    """
    from f2af.forensic_audit import audit
    from f2af.forensic_validation.experiment_runner import changed_ranges, sha, special_mutation

    truth = (provenance or {}).get("ground_truth", {}).get("native_fields", [])
    records = []
    source_sha = sha(baseline) if baseline is not None else None
    for scenario in BOUNDARY_SCENARIOS:
        case = {
            "scenario": scenario,
            "image_index": idx,
            "seed": seed,
            "status": "unavailable",
            "source_sha256": source_sha,
            "blind_audit_input": "image bytes only; mutation truth is withheld",
            "report": None,
        }
        path = None
        try:
            if baseline is None or not truth:
                case["reason"] = (
                    "Native baseline with independent native-field reference is unavailable"
                )
            else:
                with tempfile.NamedTemporaryFile(
                    dir=config.images_dir, suffix=".boundary.img", delete=False
                ) as tmp:
                    path = Path(tmp.name)
                shutil.copyfile(baseline, path)
                allowed = []
                if scenario == "truncated_acquisition":
                    limit = 6000
                    allowed = [(limit, max(0, path.stat().st_size - limit))]
                    with path.open("r+b") as image_file:
                        image_file.truncate(limit)
                elif scenario != "clean":
                    allowed = special_mutation(path, scenario, truth)
                case["allowed_ranges"] = [list(r) for r in allowed]
                case.update(changed_ranges(baseline, path, allowed))
                case["post_sha256"] = sha(path)
                case["source_ground_truth"] = provenance["ground_truth"]
                case["baseline_native_validation"] = provenance.get("baseline_fsck")
                if case["unplanned_changed_bytes"]:
                    raise ValueError("Boundary mutation changed bytes outside requested ranges")
                report = audit(path)
                case["report"] = report
                case["audit_image_unchanged"] = sha(path) == case["post_sha256"]
                if not case["audit_image_unchanged"]:
                    raise ValueError("Blind examination changed the boundary case image")
                case["structural_status"] = report["status"]
                case["decision"] = report["decision"]
                case["carrier_indicator_present"] = bool(report.get("carrier_findings"))
                case["status"] = "completed"
        except Exception as exc:
            case["status"] = "failed"
            case["reason"] = f"{type(exc).__name__}: {exc}"
        finally:
            if path is not None:
                _remove_trial_image(path)
            records.append(case)
            out = config.results_raw_dir / f"E3_boundary_{scenario}_{idx:03d}.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(case, indent=2, allow_nan=False))
    if baseline is not None and sha(baseline) != source_sha:
        raise ValueError("Boundary probes changed the source baseline")
    return records


def _summarize_boundaries(cases, planned_per_scenario):
    from collections import Counter

    structurally_anomalous = {
        "invalid_nanoseconds",
        "nat_owner_mismatch",
        "sit_allocation_mismatch",
    }
    by_scenario = {}
    for scenario in BOUNDARY_SCENARIOS:
        rows = [c for c in cases if c["scenario"] == scenario]
        completed = [c for c in rows if c["status"] == "completed"]
        decisive = [
            c
            for c in completed
            if c["structural_status"] in {"consistent_within_scope", "inconsistent"}
        ]
        anomalous = sum(c["structural_status"] == "inconsistent" for c in decisive)
        n = len(decisive)
        expected_structural = (
            None
            if scenario == "truncated_acquisition"
            else "inconsistent"
            if scenario in structurally_anomalous
            else "consistent_within_scope"
        )
        by_scenario[scenario] = {
            "n_planned": planned_per_scenario,
            "n_completed": len(completed),
            "n_decisive_structural": n,
            "status_counts": dict(Counter(c["status"] for c in rows)),
            "structural_status_counts": dict(Counter(c["structural_status"] for c in completed)),
            "decision_counts": dict(Counter(c["decision"] for c in completed)),
            "expected_structural_status": expected_structural,
            "expected_decision": "INCONCLUSIVE" if scenario == "truncated_acquisition" else None,
            "structural_anomaly_rate": anomalous / n
            if n and expected_structural is not None
            else None,
            "structural_anomaly_ci_lower": _wilson_interval(anomalous, n)[0]
            if expected_structural is not None
            else None,
            "structural_anomaly_ci_upper": _wilson_interval(anomalous, n)[1]
            if expected_structural is not None
            else None,
            "carrier_indicator_count": sum(c["carrier_indicator_present"] for c in completed),
            "nonmalicious_alert_count": sum(c["decision"] == "ANOMALOUS" for c in completed)
            if scenario in {"clean", "benign_residual"}
            else None,
        }
    return {
        "cases": cases,
        "by_scenario": by_scenario,
        "sampling_unit": "one generated baseline seed within each boundary scenario; scenarios share baselines",
        "no_pooled_independent_n": True,
        "interpretation": {
            "benign_residual": "Deliberately nonmalicious synthetic residue. Carrier indicators can be valid observations; interpreting these alerts as malicious intent creates false alerts.",
            "coherent_timestamp": "A historical change that remains internally consistent; absence of an anomaly is an expected identifiability limit, not proof of authenticity or a fabricated sensitivity success.",
            "truncated_acquisition": "Incomplete evidence requires INCONCLUSIVE and is excluded from binary structural sensitivity/error estimates.",
            "native_reference": "Native dump reference and known source files construct ground truth; the blind audit receives image bytes only.",
        },
    }
