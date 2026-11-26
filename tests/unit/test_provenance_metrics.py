import math

from f2af.evaluation.provenance import (
    compute_attack_provenance,
    compute_detector_provenance,
    compute_system_risk_index,
)


def test_attack_provenance_formulas():
    rows = compute_attack_provenance(
        {"T1": 100.0, "T2": 50.0},
        {"T1": 1.0, "T2": 0.5},
        {
            "D1": {"T1": 0.2, "T2": 0.8},
            "D2": {"T1": 0.4, "T2": 1.0},
        },
    )
    by_name = {r.technique: r for r in rows}

    assert math.isclose(by_name["T1"].stealth_score, 0.7)
    assert math.isclose(by_name["T1"].capacity_stealth_product, 70.0)
    assert math.isclose(by_name["T1"].attack_strength_index, 0.4 * 1.0 + 0.3 * 1.0 + 0.3 * 0.7)
    assert math.isclose(by_name["T2"].stealth_score, 0.1)
    assert by_name["T1"].normalized_attack_power == 1.0


def test_detector_provenance_formulas():
    rows = compute_detector_provenance(
        {
            "D1": {
                "T1": {"TPR": 1.0, "FPR": 0.0, "MCC": 1.0, "AUC_ROC": 1.0},
                "T2": {"TPR": 0.0, "FPR": 0.2, "MCC": 0.0, "AUC_ROC": 0.5},
            }
        }
    )
    row = rows[0]

    assert math.isclose(row.detection_strength_index, 0.5)
    assert math.isclose(row.false_alarm_cost, 0.1)
    assert math.isclose(row.matthews_detection_score, 0.5)
    assert math.isclose(row.mean_auc, 0.75)
    assert math.isclose(row.detection_reliability_index, 0.4 * 0.5 + 0.3 * 0.9 + 0.3 * 0.5)


def test_system_risk_index():
    attacks = compute_attack_provenance(
        {"T1": 100.0},
        {"T1": 1.0},
        {"D1": {"T1": 0.25}, "D2": {"T1": 1.0}},
    )
    sri = compute_system_risk_index(attacks, {"D1": {"T1": 0.25}, "D2": {"T1": 1.0}})

    assert math.isclose(sri, attacks[0].attack_strength_index * 0.75)
