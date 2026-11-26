"""
Formal provenance metrics for attack and detector strength.

The formulas here are intentionally small and explicit so the paper tables,
JSON reports, and tests all use the same definitions:

  ASI = 0.4 * C_norm + 0.3 * PS + 0.3 * SS
  CSP = C * SS
  DRI = 0.4 * DSI + 0.3 * (1 - FAC) + 0.3 * MDS
  SRI = sum_T sum_D ASI_T * (1 - TPR_D,T)
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass

ASI_WEIGHTS = (0.4, 0.3, 0.3)
DRI_WEIGHTS = (0.4, 0.3, 0.3)


@dataclass(frozen=True)
class AttackProvenance:
    technique: str
    capacity_bytes: float
    capacity_norm: float
    persistence_score: float
    stealth_score: float
    attack_strength_index: float
    capacity_stealth_product: float
    normalized_attack_power: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class DetectorProvenance:
    detector: str
    detection_strength_index: float
    false_alarm_cost: float
    matthews_detection_score: float
    detection_reliability_index: float
    balanced_detection_score: float
    mean_auc: float

    def to_dict(self) -> dict:
        return asdict(self)


def _mean(values: list[float]) -> float:
    finite = [float(v) for v in values if isinstance(v, (int, float)) and math.isfinite(float(v))]
    return float(sum(finite) / len(finite)) if finite else 0.0


def compute_attack_provenance(
    capacity_by_technique: dict[str, float],
    persistence_by_technique: dict[str, float],
    tpr_by_detector_technique: dict[str, dict[str, float]],
    *,
    weights: tuple[float, float, float] = ASI_WEIGHTS,
) -> list[AttackProvenance]:
    """Compute ASI, CSP, and NAP for each technique."""
    alpha, beta, gamma = weights
    if not math.isclose(alpha + beta + gamma, 1.0, abs_tol=1e-9):
        raise ValueError("ASI weights must sum to 1.0")

    techniques = sorted(
        set(capacity_by_technique)
        | set(persistence_by_technique)
        | {t for per_det in tpr_by_detector_technique.values() for t in per_det}
    )
    cmax = max([float(v) for v in capacity_by_technique.values() if float(v) >= 0] or [1.0])
    rows: list[AttackProvenance] = []
    for technique in techniques:
        capacity = max(0.0, float(capacity_by_technique.get(technique, 0.0)))
        capacity_norm = capacity / cmax if cmax > 0 else 0.0
        ps = min(1.0, max(0.0, float(persistence_by_technique.get(technique, 0.0))))
        tprs = [
            per_det[technique]
            for per_det in tpr_by_detector_technique.values()
            if technique in per_det and math.isfinite(float(per_det[technique]))
        ]
        ss = 1.0 - min(1.0, max(0.0, _mean(tprs)))
        asi = alpha * capacity_norm + beta * ps + gamma * ss
        rows.append(
            AttackProvenance(
                technique=technique,
                capacity_bytes=capacity,
                capacity_norm=capacity_norm,
                persistence_score=ps,
                stealth_score=ss,
                attack_strength_index=asi,
                capacity_stealth_product=capacity * ss,
            )
        )

    max_asi = max([r.attack_strength_index for r in rows] or [1.0])
    if max_asi <= 0:
        return rows
    return [
        AttackProvenance(
            technique=r.technique,
            capacity_bytes=r.capacity_bytes,
            capacity_norm=r.capacity_norm,
            persistence_score=r.persistence_score,
            stealth_score=r.stealth_score,
            attack_strength_index=r.attack_strength_index,
            capacity_stealth_product=r.capacity_stealth_product,
            normalized_attack_power=r.attack_strength_index / max_asi,
        )
        for r in rows
    ]


def compute_detector_provenance(
    metrics_by_detector: dict[str, dict[str, dict[str, float]]],
    *,
    weights: tuple[float, float, float] = DRI_WEIGHTS,
) -> list[DetectorProvenance]:
    """Compute DSI/FAC/MDS/DRI/BDS/BA for each detector."""
    alpha, beta, gamma = weights
    if not math.isclose(alpha + beta + gamma, 1.0, abs_tol=1e-9):
        raise ValueError("DRI weights must sum to 1.0")

    rows: list[DetectorProvenance] = []
    for detector, per_tech in sorted(metrics_by_detector.items()):
        tprs: list[float] = []
        fprs: list[float] = []
        mccs: list[float] = []
        aucs: list[float] = []
        bds_values: list[float] = []
        for values in per_tech.values():
            tpr = float(values.get("TPR", 0.0))
            fpr = float(values.get("FPR", 0.0))
            tprs.append(tpr)
            fprs.append(fpr)
            mccs.append(float(values.get("MCC", 0.0)))
            aucs.append(float(values.get("AUC_ROC", values.get("AUC", 0.0))))
            bds_values.append((tpr + (1.0 - fpr)) / 2.0)
        dsi = _mean(tprs)
        fac = _mean(fprs)
        mds = _mean(mccs)
        rows.append(
            DetectorProvenance(
                detector=detector,
                detection_strength_index=dsi,
                false_alarm_cost=fac,
                matthews_detection_score=mds,
                detection_reliability_index=alpha * dsi + beta * (1.0 - fac) + gamma * mds,
                balanced_detection_score=_mean(bds_values),
                mean_auc=_mean(aucs),
            )
        )
    return rows


def compute_system_risk_index(
    attack_rows: list[AttackProvenance],
    tpr_by_detector_technique: dict[str, dict[str, float]],
) -> float:
    """Compute SRI = sum_T sum_D ASI_T * (1 - TPR_D,T)."""
    asi = {row.technique: row.attack_strength_index for row in attack_rows}
    total = 0.0
    for per_detector in tpr_by_detector_technique.values():
        for technique, tpr in per_detector.items():
            if technique in asi:
                total += asi[technique] * (1.0 - min(1.0, max(0.0, float(tpr))))
    return float(total)


__all__ = [
    "ASI_WEIGHTS",
    "DRI_WEIGHTS",
    "AttackProvenance",
    "DetectorProvenance",
    "compute_attack_provenance",
    "compute_detector_provenance",
    "compute_system_risk_index",
]
