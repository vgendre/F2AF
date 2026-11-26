"""Native image checks without formatter masks or assumed-zero live metadata."""
from __future__ import annotations

from ..techniques.carrier_validation import plan_carriers


def native_statistics(detector, transition=False):
    from .detector import DetectionResult, ScanStatus
    from .statistics import entropy_test

    regions = [('nat', 'NAT_null_ino_fields'), ('sit', 'SIT_slack'),
               ('orphan', 'orphan_slots'), ('checkpoint', 'checkpoint_reserved'),
               ('nodesl', 'node_page_iaddr'), ('segment', 'segment_block_framing')]
    results = []
    for key, region in regions:
        try:
            if key in ('checkpoint', 'nodesl', 'segment'):
                raise ValueError('No validated zero-content statistical baseline for live or residual data')
            plan = plan_carriers(detector.image, key)
            if not plan.ranges:
                raise ValueError('No applicable carrier bytes in the selected checkpoint state')
            data = b''.join(detector.image.read(at, n) for at, n in plan.ranges)
            if transition:
                result = detector._scan_region(data, region, expected_clean=True)
                result.limitation += ' Selected-state candidate bytes only; residual content is not proof of hiding.'
            else:
                er = entropy_test(data, region)
                alert = er.entropy_bits > detector.PAYLOAD_THRESHOLD
                result = DetectionResult(
                    detector.name, region, alert, min(er.entropy_bits / 8., 1.),
                    er.entropy_bits, None,
                    f'Selected-state candidate bytes: H={er.entropy_bits:.6f} bits/byte; n={len(data)}.',
                    'Fixed legacy threshold; not calibrated on these test images. Residue may be benign.',
                    'unknown' if alert else 'none',
                )
            results.append(result)
        except (ValueError, OSError) as exc:
            results.append(DetectionResult(
                detector.name, region, False, 0., 0., None, str(exc),
                'Unavailable scope is excluded from detection error-rate denominators.',
                'SKIP', ScanStatus.INCONCLUSIVE,
            ))
    return results


def native_structure(detector):
    from ..forensic_audit import audit
    from .detector import DetectionResult, ScanStatus

    report = audit(detector.image.path)
    decision = report['decision']
    status = {'ANOMALOUS': ScanStatus.ANOMALOUS,
              'NO_ANOMALY_WITHIN_SCOPE': ScanStatus.CLEAN}.get(decision, ScanStatus.INCONCLUSIVE)
    evidence = '; '.join(sorted({x['code'] for x in report['issues']
                                if x['severity'] != 'information'} |
                               {x['code'] for x in report['carrier_findings']}))
    return [DetectionResult(
        detector.name, 'filesystem_state', status is ScanStatus.ANOMALOUS,
        1. if status is ScanStatus.ANOMALOUS else 0.,
        float(len(report['carrier_findings']) + sum(x['severity'] == 'contradicted' for x in report['issues'])),
        None, evidence or decision,
        'Selected-checkpoint structural consistency and bounded residue indicators; '
        'no segment-content intent classifier, no proof of malicious activity. Coverage: '
        + str(report['coverage']),
        'SKIP' if status is ScanStatus.INCONCLUSIVE else 'unknown', status,
    )]
