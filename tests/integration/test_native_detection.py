"""Native file-backed checks: no loop device, mount, or physical media."""
import shutil
import subprocess

import pytest

from f2af.analysis.detector import (
    EntropyAnomalyDetector,
    F2FSStructuralConsistencyDetector,
    MarkovChainTransitionDetector,
    ScanStatus,
)
from f2af.parser.image import F2FSImage


@pytest.fixture
def populated_native(tmp_path):
    if not shutil.which('mkfs.f2fs') or not shutil.which('sload.f2fs'):
        pytest.skip('f2fs-tools required')
    path = tmp_path / 'native.img'
    with path.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.f2fs', '-f', '-t', '0', str(path)], check=True, capture_output=True)
    source = tmp_path / 'files'
    source.mkdir()
    (source / 'known.txt').write_bytes(b'Native validation content.\n' * 300)
    subprocess.run(['sload.f2fs', '-f', str(source), str(path)], check=True, capture_output=True)
    return path


def test_native_clean_metadata_is_not_an_attack(populated_native):
    with F2FSImage(populated_native) as image:
        results = F2FSStructuralConsistencyDetector(image).scan_all()
    assert results
    assert not any(r.is_anomalous for r in results), [r.to_dict() for r in results]


@pytest.mark.parametrize('detector', [EntropyAnomalyDetector, MarkovChainTransitionDetector])
def test_native_statistics_do_not_assume_live_fields_are_zero(populated_native, detector):
    with F2FSImage(populated_native) as image:
        results = detector(image).scan_all()
    assert not any(r.is_anomalous for r in results), [r.to_dict() for r in results]
    checkpoint = next(r for r in results if r.target_region == 'checkpoint_reserved')
    assert checkpoint.status is ScanStatus.INCONCLUSIVE


def test_native_cli_hide_clear_restores_original(populated_native, tmp_path):
    import hashlib

    from click.testing import CliRunner

    from f2af.cli import cli

    before = hashlib.sha256(populated_native.read_bytes()).hexdigest()
    payload = tmp_path / 'secret.txt'
    payload.write_bytes(b'Known payload for native CLI validation')
    result = CliRunner().invoke(cli, ['hide', '--image', str(populated_native),
        '--technique', 'nat', '--input', str(payload), '--passphrase', 'lab-test'])
    assert result.exit_code == 0, result.output
    assert populated_native.with_name(populated_native.name + '.f2af-nat.json').exists()
    recovered = tmp_path / 'recovered.txt'
    result = CliRunner().invoke(cli, ['reveal', '--image', str(populated_native),
        '--technique', 'nat', '--output', str(recovered), '--passphrase', 'lab-test'])
    assert result.exit_code == 0, result.output
    assert recovered.read_bytes() == payload.read_bytes()
    result = CliRunner().invoke(cli, ['clear', '--image', str(populated_native),
        '--technique', 'nat', '--yes'])
    assert result.exit_code == 0, result.output
    assert hashlib.sha256(populated_native.read_bytes()).hexdigest() == before
