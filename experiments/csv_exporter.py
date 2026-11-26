#!/usr/bin/env python3
"""
csv_exporter.py — Export consolidated JSON results to CSV.

Usage:
    python3 experiments/csv_exporter.py \
        --results-dir results/reproduction_n10 \
        --out-dir results/csv
"""
from __future__ import annotations

import argparse
import csv
import json
from collections.abc import Iterable
from pathlib import Path

import numpy as np


def _load(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(
            f"\n  Missing: {path}\n"
            "  Run 'python -m f2af.cli experiment --output-dir results/reproduction_n10' first."
        )
    with path.open() as f:
        return json.load(f)


def _write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        print(f"  WARNING: no rows → {path}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def export_capacity(rd: Path, od: Path) -> Path:
    data = _load(rd / "E1_capacity_consolidated.json")
    obs = data.get("observations_by_technique_and_size", {})
    summary, observations = [], []

    for tech, sizes in obs.items():
        for sz, cell in sizes.items():
            # New schema: per-fill measurements under fill_level_measurements.
            fill_map = cell.get("fill_level_measurements", {})
            cap = cell.get("capacity_bytes", "")
            if isinstance(fill_map, dict) and fill_map:
                for fill_key, fill_cell in fill_map.items():
                    raw = fill_cell.get("raw", []) if isinstance(fill_cell, dict) else []
                    if not raw:
                        continue
                    ci = fill_cell.get("ci", {}) if isinstance(fill_cell, dict) else {}
                    summary.append({
                        "technique": tech,
                        "image_size_mb": sz,
                        "fill_level": fill_key,
                        "capacity_bytes": cap,
                        "n": len(raw),
                        "mean_bytes": np.mean(raw),
                        "std_bytes": np.std(raw),
                        "min_bytes": np.min(raw),
                        "max_bytes": np.max(raw),
                        "ci_low": ci.get("lower", ""),
                        "ci_high": ci.get("upper", ""),
                    })
                    for i, v in enumerate(raw):
                        observations.append({
                            "technique": tech,
                            "image_size_mb": sz,
                            "fill_level": fill_key,
                            "trial": i,
                            "bytes_hidden": v,
                        })
                continue

            # Backward compatibility for older result schemas with direct sample and CI fields.
            raw = cell.get("raw", []) if isinstance(cell, dict) else []
            if not raw:
                continue
            ci = cell.get("ci", {}) if isinstance(cell, dict) else {}
            summary.append({
                "technique": tech,
                "image_size_mb": sz,
                "fill_level": "aggregate",
                "capacity_bytes": cap,
                "n": len(raw),
                "mean_bytes": np.mean(raw),
                "std_bytes": np.std(raw),
                "min_bytes": np.min(raw),
                "max_bytes": np.max(raw),
                "ci_low": ci.get("lower", ""),
                "ci_high": ci.get("upper", ""),
            })
            for i, v in enumerate(raw):
                observations.append({
                    "technique": tech,
                    "image_size_mb": sz,
                    "fill_level": "aggregate",
                    "trial": i,
                    "bytes_hidden": v,
                })

    _write_csv(od / "E1_capacity_summary.csv", summary)
    _write_csv(od / "E1_capacity_observations.csv", observations)
    print("  E1 capacity exported")
    return od / "E1_capacity_summary.csv"


def export_stability(rd: Path, od: Path) -> Path:
    data = _load(rd / "E2_stability_consolidated.json")
    res = data.get("results", {})
    rows = []
    for tech, stresses in res.items():
        for stress, v in stresses.items():
            # E2 consolidated schema uses full_recoveries / mean_recovery_rate /
            # ci_lower / ci_upper (the older 'successes'/'survival_rate' keys never
            # existed here, which silently produced an all-zero summary).
            skipped = bool(v.get("skipped"))
            successes = v.get("full_recoveries", v.get("successes"))
            trials = v.get("trials", 0)
            rate = v.get("mean_recovery_rate", v.get("survival_rate"))
            rows.append({
                "technique": tech,
                "stress_type": stress,
                "skipped": skipped,
                "successes": "" if successes is None else successes,
                "trials": trials,
                "survival_rate": "" if rate is None else rate,
                "wilson_ci_low": v.get("ci_lower", v.get("wilson_ci_lower", "")),
                "wilson_ci_high": v.get("ci_upper", v.get("wilson_ci_upper", "")),
            })
    _write_csv(od / "E2_stability_summary.csv", rows)
    print("  E2 stability exported")
    return od / "E2_stability_summary.csv"


def _iter_detection_rows(dr: dict) -> Iterable[dict]:
    preferred_payload_order = ("unencrypted", "aes256gcm", "low_entropy_text", "sparse", "aes256gcm_encrypted")
    for detector, techs in dr.items():
        for technique, payloads in techs.items():
            payload_types = [p for p in preferred_payload_order if p in payloads]
            payload_types += [p for p in payloads.keys() if p not in payload_types]
            for payload_type in payload_types:
                v = payloads.get(payload_type, {})
                if not v:
                    continue
                # Support both old schema (detected/n/detection_rate)
                # and new schema (TP/n_artifact/TPR)
                detected = v.get("detected", v.get("TP", 0))
                n        = v.get("n",        v.get("n_artifact", 0))
                rate     = v.get("detection_rate", v.get("TPR", 0.0))
                yield {
                    "detector":       detector,
                    "technique":      technique,
                    "payload_type":   payload_type,
                    "detected":       detected,
                    "n":              n,
                    "detection_rate": rate,
                    "FPR":            v.get("FPR", ""),
                    "AUC_ROC":        v.get("AUC_ROC", ""),
                    "TP":             v.get("TP", ""),
                    "FP":             v.get("FP", ""),
                    "FN":             v.get("FN", ""),
                    "TN":             v.get("TN", ""),
                    "MCC":            v.get("MCC", ""),
                    "BalancedAcc":    v.get("BalancedAcc", ""),
                    "Specificity":    v.get("Specificity", ""),
                    "RiskScore":      v.get("RiskScore", ""),
                    "DetectionProb":  v.get("DetectionProb", ""),
                }


def export_detection(rd: Path, od: Path) -> Path:
    data = _load(rd / "E3_detection_consolidated.json")
    # Support both schema versions
    dr = data.get("detection_rates") or data.get("metrics", {})
    rows = []
    rows.extend(_iter_detection_rows(dr))
    _write_csv(od / "E3_detection_summary.csv", rows)
    _export_detector_confusion_like(rows, od / "detector_confusion_like.csv")
    print("  E3 detection exported")
    return od / "E3_detection_summary.csv"


def _export_detector_confusion_like(rows: list[dict], out_path: Path) -> None:
    """
    Export confusion-style aggregated metrics from E3 positive-class trials.

    Notes:
      - E3 detection trials are payload-present cells (positive class).
      - This table therefore reports TP/FN and sensitivity (TPR).
      - FP/TN should be sourced from clean-image baseline runs.
    """
    aggregate: dict[tuple[str, str], dict[str, int]] = {}
    for row in rows:
        detector = str(row.get("detector", ""))
        payload_type = str(row.get("payload_type", ""))
        key = (detector, payload_type)
        detected = int(row.get("detected", 0) or 0)
        total = int(row.get("n", 0) or 0)
        bucket = aggregate.setdefault(key, {"tp": 0, "total_pos": 0})
        bucket["tp"] += detected
        bucket["total_pos"] += total

    out_rows: list[dict] = []
    for (detector, payload_type), vals in aggregate.items():
        tp = vals["tp"]
        total_pos = vals["total_pos"]
        fn = max(total_pos - tp, 0)
        sensitivity = (tp / total_pos) if total_pos else 0.0
        out_rows.append({
            "detector": detector,
            "payload_type": payload_type,
            "tp": tp,
            "fn": fn,
            "total_positive": total_pos,
            "sensitivity_tpr": sensitivity,
            "specificity_tnr": "",
            "precision_ppv": "",
            "f1": "",
            "note": "TP/FN from payload-present trials only; FP/TN require clean baseline.",
        })

    _write_csv(out_path, out_rows)


def export_ablation(rd: Path, od: Path) -> Path | None:
    data = _load(rd / "E4_ablation_consolidated.json")
    rows = []
    for ablation_key, ablation_data in data.items():
        if isinstance(ablation_data, dict):
            for variant, vals in ablation_data.items():
                if variant == "note":
                    continue
                if isinstance(vals, dict):
                    rows.append({"ablation": ablation_key, "variant": variant,
                                 **{str(k): str(v) for k, v in vals.items()
                                    if not isinstance(v, dict)}})
    if rows:
        # Collect union of all fieldnames so DictWriter never hits a KeyError
        all_fields = list(dict.fromkeys(k for row in rows for k in row))
        path = od / "E4_ablation_summary.csv"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=all_fields, extrasaction="ignore",
                               restval="")
            w.writeheader()
            w.writerows(rows)
        print(f"  E4 ablation exported ({len(rows)} rows)")
        return path
    else:
        print("  WARNING: no ablation rows found")
        return None


def export_all(results_dir: str | Path = "results/reproduction_n10",
               out_dir: str | Path = "results/csv") -> list[Path]:
    rd = Path(results_dir)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    print(f"Exporting {rd} -> {od}")
    paths: list[Path] = []
    paths.append(export_capacity(rd, od))
    paths.append(export_stability(rd, od))
    paths.append(export_detection(rd, od))
    ablation = export_ablation(rd, od)
    if ablation is not None:
        paths.append(ablation)
    print("All CSVs exported successfully.")
    return paths


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results-dir", default="results/reproduction_n10")
    p.add_argument("--out-dir",     default="results/csv")
    args = p.parse_args()
    export_all(args.results_dir, args.out_dir)


if __name__ == "__main__":
    main()
