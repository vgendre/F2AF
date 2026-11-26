"""Native population ground truth in the existing experiment image factory."""
import hashlib
import json
import re
import shutil
import subprocess

import pytest

from experiments.image_factory import RealImageFactory

pytestmark = pytest.mark.skipif(
    any(not shutil.which(tool) for tool in ('mkfs.f2fs', 'sload.f2fs', 'fsck.f2fs', 'dump.f2fs')),
    reason='Native population requires f2fs-tools',
)


def test_native_population_records_independent_ground_truth(tmp_path):
    path = RealImageFactory(tmp_path).create(64, seed=173, index=0)
    record = json.loads(path.with_suffix('.provenance.json').read_text())
    truth = record['ground_truth']
    assert len(truth['files']) >= 3
    assert record['baseline_fsck']['valid'] is True
    assert record['baseline_fsck']['image_unchanged'] is True
    # Verify source bytes independently of the F2AF parser.
    for item in truth['files']:
        source = tmp_path / truth['source_directory'] / item['path']
        assert source.stat().st_size == item['size_bytes']
        assert hashlib.sha256(source.read_bytes()).hexdigest() == item['sha256']
    # The upstream tool must see populated regular files on the native image.
    result = subprocess.run(['fsck.f2fs', '--dry-run', '-t', str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert all(item['path'].split('/')[-1] in result.stdout for item in truth['files'])
    extracted = tmp_path / 'upstream_extraction'
    extracted.mkdir()
    for item in truth['files']:
        name = item['path'].split('/')[-1]
        nid = re.search(re.escape(name) + r" <ino = 0x([0-9a-f]+)>", result.stdout).group(1)
        dumped = subprocess.run(['dump.f2fs', '-i', nid, str(path)], input='y\n',
                                cwd=extracted, capture_output=True, text=True)
        assert dumped.returncode == 0, dumped.stdout + dumped.stderr
        assert hashlib.sha256((extracted / 'lost_found' / name).read_bytes()).hexdigest() == item['sha256']
    assert record['sha256'] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_native_seed_changes_content_uuid_and_tree_is_reproducible(tmp_path):
    records = []
    for folder, seed in [('a', 17), ('b', 17), ('c', 18)]:
        path = RealImageFactory(tmp_path / folder).create(64, seed, 0)
        records.append(json.loads(path.with_suffix('.provenance.json').read_text()))
    assert records[0]['ground_truth']['files'] == records[1]['ground_truth']['files']
    assert records[0]['filesystem_uuid'] == records[1]['filesystem_uuid']
    assert records[0]['filesystem_uuid'] != records[2]['filesystem_uuid']
    assert records[0]['ground_truth']['files'] != records[2]['ground_truth']['files']


def test_runner_rejects_empty_size_override():
    from experiments.runner import run_all
    with pytest.raises(ValueError, match='image_sizes_mb'):
        run_all(image_sizes_mb=[])


@pytest.mark.parametrize(('seed', 'features'), [
    (0, []), (1, ['extra_attr', 'inode_crtime']),
    (2, ['extra_attr', 'inode_checksum', 'sb_checksum', 'inode_crtime']),
])
def test_native_feature_profiles_are_recorded_and_validated(tmp_path, seed, features):
    path = RealImageFactory(tmp_path).create(64, seed)
    record = json.loads(path.with_suffix('.provenance.json').read_text())
    assert record['features'] == features
    assert record['ground_truth']['features'] == features
    assert record['baseline_fsck']['valid'] is True


def test_native_conditions_share_pristine_seed_base(tmp_path):
    factory = RealImageFactory(tmp_path)
    first = factory.create(64, 17, index=0)
    record = json.loads(first.with_suffix('.provenance.json').read_text())
    base = tmp_path / record['base_image_path']
    assert base.exists()
    expected = hashlib.sha256(first.read_bytes()).hexdigest()
    with first.open('r+b') as stream:
        stream.write(b'changed condition')
    second = factory.create(64, 17, index=1)
    assert hashlib.sha256(second.read_bytes()).hexdigest() == expected
    assert hashlib.sha256(base.read_bytes()).hexdigest() == expected
    truth = record['ground_truth']
    assert len(truth['native_fields']) == 7
    assert truth['field_agreement']['matched'] == truth['field_agreement']['total'] == 84
    assert truth['field_agreement']['unavailable'] == 0
    with base.open('r+b') as stream:
        stream.write(b'changed base')
    from experiments.image_factory import ImageCreationError
    with pytest.raises(ImageCreationError, match='hash'):
        factory.create(64, 17, index=2)
