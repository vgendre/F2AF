"""Detector-independent scoring for F2AF-Bench predictions."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

from .scenarios import REGIONS


def _safe_div(num: int | float, den: int | float) -> float:
    return float(num / den) if den else 0.0


def _binary_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | int]:
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    fpr = _safe_div(fp, fp + tn)
    specificity = _safe_div(tn, tn + fp)
    f1 = _safe_div(2 * tp, 2 * tp + fp + fn)
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn - fp * fn) / denom) if denom else 0.0
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "TPR": round(recall, 4),
        "FPR": round(fpr, 4),
        "Specificity": round(specificity, 4),
        "F1": round(f1, 4),
        "BalancedAcc": round((recall + specificity) / 2, 4),
        "MCC": round(mcc, 4),
    }


def _prediction_by_record(predictions: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed = {}
    for pred in predictions:
        record_id = str(pred.get("record_id", ""))
        if not record_id:
            continue
        indexed[record_id] = pred
    return indexed


def _record_id(record: dict[str, Any]) -> str:
    return str(record.get("record_id", ""))


def _label_regions(record: dict[str, Any]) -> dict[str, bool]:
    labels = record.get("label_regions") or {}
    return {region: bool(labels.get(region, 0)) for region in REGIONS}


def _predicted_regions(prediction: dict[str, Any] | None) -> dict[str, bool]:
    if not prediction:
        return dict.fromkeys(REGIONS, False)
    regions = prediction.get("predicted_regions") or {}
    return {region: bool(regions.get(region, False)) for region in REGIONS}


def _status(prediction: dict[str, Any] | None) -> str:
    if not prediction:
        return "missing"
    return str(prediction.get("status", "complete"))


def score_predictions(
    manifest: dict[str, Any],
    predictions: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Score detector predictions against F2AF-Bench region-level ground truth.

    Predictions with status other than "complete" are counted as inconclusive
    and excluded from TP/FP/FN/TN.
    """
    records = list(manifest.get("records") or [])
    pred_by_id = _prediction_by_record(predictions)

    image_counts = Counter(TP=0, FP=0, FN=0, TN=0)
    region_counts = Counter(TP=0, FP=0, FN=0, TN=0)
    scenario_region_counts: dict[str, Counter] = defaultdict(Counter)
    scenario_image_counts: dict[str, Counter] = defaultdict(Counter)
    status_counts = Counter()
    complete_detection = 0
    partial_detection = 0
    multi_region_records = 0

    for record in records:
        rid = _record_id(record)
        pred = pred_by_id.get(rid)
        pred_status = _status(pred)
        status_counts[pred_status] += 1
        if pred_status != "complete":
            continue

        scenario_id = str(record.get("scenario_id", "unknown"))
        truth_image = bool(record.get("label_image", 0))
        pred_image = bool((pred or {}).get("predicted_image_label", False))
        if truth_image and pred_image:
            image_counts["TP"] += 1
            scenario_image_counts[scenario_id]["TP"] += 1
        elif not truth_image and pred_image:
            image_counts["FP"] += 1
            scenario_image_counts[scenario_id]["FP"] += 1
        elif truth_image and not pred_image:
            image_counts["FN"] += 1
            scenario_image_counts[scenario_id]["FN"] += 1
        else:
            image_counts["TN"] += 1
            scenario_image_counts[scenario_id]["TN"] += 1

        truth_regions = _label_regions(record)
        pred_regions = _predicted_regions(pred)
        positive_regions = [r for r, v in truth_regions.items() if v]
        detected_positive = 0
        if len(positive_regions) > 1:
            multi_region_records += 1

        for region in REGIONS:
            truth = truth_regions[region]
            predicted = pred_regions[region]
            if truth and predicted:
                region_counts["TP"] += 1
                scenario_region_counts[scenario_id]["TP"] += 1
                detected_positive += 1
            elif not truth and predicted:
                region_counts["FP"] += 1
                scenario_region_counts[scenario_id]["FP"] += 1
            elif truth and not predicted:
                region_counts["FN"] += 1
                scenario_region_counts[scenario_id]["FN"] += 1
            else:
                region_counts["TN"] += 1
                scenario_region_counts[scenario_id]["TN"] += 1

        if len(positive_regions) > 1:
            if detected_positive == len(positive_regions):
                complete_detection += 1
            if detected_positive > 0:
                partial_detection += 1

    scenario_metrics = {}
    for scenario_id, counts in scenario_region_counts.items():
        image = scenario_image_counts[scenario_id]
        scenario_metrics[scenario_id] = {
            "image": _binary_metrics(
                image["TP"],
                image["FP"],
                image["FN"],
                image["TN"],
            ),
            "region": _binary_metrics(
                counts["TP"],
                counts["FP"],
                counts["FN"],
                counts["TN"],
            ),
        }

    n_complete = sum(1 for pred in pred_by_id.values() if _status(pred) == "complete")
    inconclusive = sum(v for k, v in status_counts.items() if k != "complete")
    return {
        "schema_version": "f2af-bench-score-1.0",
        "n_records": len(records),
        "n_predictions": len(predictions),
        "n_complete_predictions": n_complete,
        "missing_predictions": status_counts.get("missing", 0),
        "inconclusive_predictions": inconclusive,
        "image_level": _binary_metrics(
            image_counts["TP"],
            image_counts["FP"],
            image_counts["FN"],
            image_counts["TN"],
        ),
        "region_level": _binary_metrics(
            region_counts["TP"],
            region_counts["FP"],
            region_counts["FN"],
            region_counts["TN"],
        ),
        "scenario_metrics": scenario_metrics,
        "multi_region": {
            "n_records": multi_region_records,
            "complete_detection_rate": round(_safe_div(complete_detection, multi_region_records), 4),
            "partial_detection_rate": round(_safe_div(partial_detection, multi_region_records), 4),
        },
        "status_counts": dict(status_counts),
    }
