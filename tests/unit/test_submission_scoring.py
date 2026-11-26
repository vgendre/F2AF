from pathlib import Path
from types import SimpleNamespace

import pytest

from experiments import exp_detection as e3
from f2af.analysis.detector import DetectionResult, ScanStatus


def scan_result(region, status):
    return DetectionResult('test', region, status is ScanStatus.ANOMALOUS,
                           0.8, 1.0, None, 'test evidence', '', 'none', status=status)


@pytest.mark.parametrize('results', [
    [scan_result('SIT_padding', ScanStatus.CLEAN)],
    [scan_result('NAT_slack', ScanStatus.INCONCLUSIVE)],
])
def test_unexamined_target_is_inconclusive_for_both_classes(monkeypatch, results):
    class Detector:
        name = 'test'
        def __init__(self, image):
            pass
        def scan_all(self):
            return results
    monkeypatch.setattr(e3, 'ALL_DETECTOR_CLASSES', [Detector])
    attacked, clean = [], []
    e3._run_detectors_on_image(None, Path('test.img'), 'NAT Manipulation', 'unencrypted', 0, attacked)
    e3._run_detectors_on_image(None, Path('test.img'), '__clean__', 'clean_baseline', 0, clean)
    assert attacked[0].is_anomalous == 'SKIP'
    assert next(o for o in clean if o.technique_name == 'NAT Manipulation').is_anomalous == 'SKIP'


def test_no_controls_means_unknown_fpr_and_no_threshold_advice():
    summary = e3._aggregate_metrics([], [], SimpleNamespace(to_dict=lambda: {}), 1)
    for value in summary['threshold_recommendations'].values():
        assert value['fpr'] is None
        assert 'No FP observed' not in value['recommendation']
    assert 'TPR=1.0' not in summary['key_finding']


def test_zero_event_bound_is_exact_binomial():
    detector = e3.DETECTORS[0]
    obs = e3.DetectionObservation('__clean__', detector, 'clean_baseline', 0, False, 0.0, '', 0.0)
    summary = e3._aggregate_metrics([], [obs], SimpleNamespace(to_dict=lambda: {}), 1)
    assert summary['threshold_recommendations'][detector]['fpr_upper_95_if_zero_fp'] == pytest.approx(0.95)


def test_aggregate_retains_trial_records_including_abstentions():
    obs = e3.DetectionObservation('NAT Manipulation', e3.DETECTORS[0], 'unencrypted', 0, 'SKIP', 0.0, 'read failed', 0.0)
    summary = e3._aggregate_metrics([obs], [], SimpleNamespace(to_dict=lambda: {}), 1)
    assert summary['artifact_observations'][0]['evidence'] == 'read failed'
    assert summary['coverage']['artifact_inconclusive'] == 1


def test_scan_controls_cannot_replace_missing_matched_controls():
    detector = e3.DETECTORS[0]
    artifact = e3.DetectionObservation('NAT Manipulation', detector, 'unencrypted', 0, True, 0.8, '', 0.0)
    clean = e3.DetectionObservation('__clean__', detector, 'clean_baseline', 0, False, 0.0, '', 0.0)
    summary = e3._aggregate_metrics([artifact], [clean], SimpleNamespace(to_dict=lambda: {}), 1)
    cell = summary['metrics'][detector]['NAT Manipulation']['unencrypted']
    assert cell['n_clean'] == 0
    assert cell['FPR'] is None
    assert cell['F1'] is None


def test_encrypted_payload_respects_fill_budget_and_authenticates():
    from f2af.crypto.engine import decrypt
    payload = e3._make_encrypted_payload(128, seed=42)
    assert len(payload) == 128
    assert len(decrypt(payload, e3.PASSPHRASE)) == 84


def test_crypto_budget_too_small_is_explicit():
    with pytest.raises(ValueError, match='envelope'):
        e3._make_encrypted_payload(30, seed=42)


def test_unavailable_auc_exports_as_strict_json_null():
    import json
    obs = e3.DetectionObservation('NAT Manipulation', e3.DETECTORS[0], 'unencrypted', 0, True, 0.8, '', 0.0)
    summary = e3._aggregate_metrics([obs], [], SimpleNamespace(to_dict=lambda: {}), 1)
    assert summary['metrics'][e3.DETECTORS[0]]['NAT Manipulation']['unencrypted']['AUC_ROC'] is None
    json.dumps(summary, allow_nan=False)


@pytest.mark.parametrize('data', [b'', b'x'])
def test_insufficient_transition_data_is_inconclusive(data):
    from f2af.analysis.detector import MarkovChainTransitionDetector
    result = MarkovChainTransitionDetector(None)._scan_region(data, 'SIT_slack')
    assert result.status is ScanStatus.INCONCLUSIVE
    assert result.payload_type_detected == 'SKIP'
