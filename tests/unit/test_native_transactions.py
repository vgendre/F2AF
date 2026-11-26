"""Transactions on native regular-file images; no mounting or devices required."""
import shutil
import subprocess

import pytest

from f2af.evidence_io.image import EvidenceError
from f2af.parser.image import F2FSImage


@pytest.fixture
def native_path(tmp_path):
    tool = shutil.which('mkfs.f2fs')
    if not tool:
        pytest.skip('mkfs.f2fs is unavailable')
    path = tmp_path / 'native.img'
    with path.open('wb') as stream:
        stream.truncate(128 * 1024 * 1024)
    subprocess.run([tool, '-f', str(path)], check=True, capture_output=True)
    return path


def technique(image, key):
    from f2af.techniques.evidence_transaction import TransactionalTechnique
    cls = type('NativeTransaction', (TransactionalTechnique,), {'key': key})
    return cls(image)


def test_strict_adapter_bounds_and_state_lifecycle(native_path):
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        state = image.state
        assert state.sb.block_count * 4096 <= image.available
        assert image.block(0) == image.read(0, 4096)
        with pytest.raises(EvidenceError):
            image.read(image.available - 1, 2)
        with pytest.raises(EvidenceError):
            image.write_bytes(image.available, b'x')
        with pytest.raises(EvidenceError):
            image.read(-1, 1)
        assert image.stat_unchanged()
        original = image.read(0, 1)
        image.write_bytes(0, original)
        image.sync()
        assert state.image.file.closed
        assert image.state is not state
        assert image.stat_unchanged()
    assert image._state_reader is None
    with pytest.raises(ValueError, match="closed"):
        _ = image.state


@pytest.mark.parametrize('key', ['nat', 'sit', 'segment'])
def test_native_transaction_restores_exact_image(native_path, key):
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        before = image.sha256
        tx = technique(image, key)
        assert tx.capacity() >= 32
        assert tx.write(b'native payload\x00\xff') == 16
        assert image.sha256 != before
        assert tx.read() == b'native payload\x00\xff'
    # Restoration survives reopening and has no dependency on a recomputed plan.
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        tx = technique(image, key)
        tx.plan = lambda: pytest.fail('read/clear must use the committed record')
        assert tx.read() == b'native payload\x00\xff'
        tx.clear()
        assert image.sha256 == before


@pytest.mark.parametrize('key', ['checkpoint', 'nodesl'])
def test_structural_writes_require_explicit_permission(native_path, key):
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        tx = technique(image, key)
        before = image.sha256
        with pytest.raises(PermissionError, match='structural'):
            tx.write(b'x')
        assert image.sha256 == before


def test_readonly_and_undesigned_copy_reject_writes(native_path):
    with F2FSImage(native_path) as image:
        with pytest.raises(PermissionError):
            image.write_bytes(0, b'x')
        with pytest.raises(PermissionError):
            technique(image, 'nat').write(b'x')
    with F2FSImage(native_path, writable=True) as image:
        with pytest.raises(PermissionError):
            technique(image, 'nat').write(b'x')


def test_clear_refuses_unrelated_image_change(native_path):
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        tx = technique(image, 'nat')
        tx.write(b'x')
        image.write_bytes(0, b'x')
        with pytest.raises(ValueError, match='changed'):
            tx.clear()


def test_orphan_absence_has_no_capacity(native_path):
    with F2FSImage(native_path) as image:
        tx = technique(image, 'orphan')
        assert tx.capacity() == 0
        assert tx.plan().ranges == []


@pytest.mark.parametrize('key', ['checkpoint', 'nodesl'])
def test_designated_structural_transaction_recovery(native_path, tmp_path, key):
    if key == 'nodesl':
        tool = shutil.which('sload.f2fs')
        if not tool:
            pytest.skip('sload.f2fs is unavailable')
        source = tmp_path / 'source'
        source.mkdir()
        (source / 'file').write_bytes(b'a' * 16384)
        subprocess.run([tool, '-f', str(source), str(native_path)], check=True, capture_output=True)
    with F2FSImage(native_path, writable=True, lab_copy=True,
                   allow_structural_change=True) as image:
        before = image.sha256
        tx = technique(image, key)
        assert tx.capacity() >= 32
        tx.write(b'structural payload' * 8)
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        tx = technique(image, key)
        tx.plan = lambda: pytest.fail('damaged structure must not be replanned')
        assert tx.read() == b'structural payload' * 8
        tx.clear()
        assert image.sha256 == before


def test_nat_plan_excludes_new_addr_and_journal_entries(native_path):
    from f2af.techniques.carrier_validation import nat_records
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        nid, _, at = next((n, e, a) for n, e, a in nat_records(image) if e['block'] == 0)
        image.write_bytes(at + 5, b'\xff' * 4)  # NEW_ADDR is reserved, never free.
        assert (at + 1, 4) not in technique(image, 'nat').plan().ranges
        image.write_bytes(at + 5, b'\x00' * 4)
        image.state.nat_journal[nid] = {'ino': 0, 'block': 0, 'version': 0}
        assert (at + 1, 4) not in technique(image, 'nat').plan().ranges


def test_clear_rehashes_after_external_change(native_path):
    with F2FSImage(native_path, writable=True, lab_copy=True) as image:
        tx = technique(image, 'nat')
        tx.write(b'x')
        with native_path.open('r+b') as external:
            external.write(b'!')
            external.flush()
        with pytest.raises(ValueError, match='changed'):
            tx.clear()
        # Failed clear must leave the carrier transaction intact.
        assert tx.read() == b'x'
