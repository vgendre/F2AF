"""Layout checks against native f2fs-tools images, without mounts or devices."""
import importlib
import shutil
import struct
import subprocess

import pytest

from f2af.evidence_io.image import EvidenceError, ImageReader


def test_layout_module_is_available():
    assert importlib.util.find_spec('f2af.parser.layout') is not None


def test_bounded_primitives_and_entries():
    layout = importlib.import_module('f2af.parser.layout')
    for reader in (layout.u16, layout.u32, layout.u64):
        with pytest.raises(EvidenceError):
            reader(b'\0', 0)
        with pytest.raises(EvidenceError):
            reader(b'\0' * 16, -1)
    assert layout.bit_msb(b'\x81', 0) == 1
    assert layout.bit_msb(b'\x81', 7) == 1
    with pytest.raises(EvidenceError):
        layout.bit_msb(b'', 0)
    assert layout.nat_entry(struct.pack('<BII', 7, 3, 123), 0) == {'version': 7, 'ino': 3, 'block': 123}
    entry = layout.sit_entry(struct.pack('<H64sQ', (2 << 10) | 1, b'\x80' + bytes(63), 42), 0)
    assert (entry['count'], entry['type'], entry['mtime']) == (1, 2, 42)
    assert layout.newer(0, (1 << 64) - 1)
    assert not layout.newer(0, 0)


@pytest.fixture(scope='module')
def native_image(tmp_path_factory):
    if not shutil.which('mkfs.f2fs'):
        pytest.skip('native f2fs-tools unavailable')
    path = tmp_path_factory.mktemp('layout-native') / 'native.img'
    with path.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.f2fs', '-f', str(path)], check=True, capture_output=True)
    return path


def test_native_state_root_nat_sit_and_checkpoint_crc(native_image):
    from f2af.parser.layout import checkpoint_header, nat_entry, sit_entry
    from f2af.parser.state import resolve
    with ImageReader(native_image) as image:
        state = resolve(image)
        assert state.sb.root_ino == 3
        assert state.checkpoint['pack'] == 0
        assert len(state.nat_bitmap) == state.checkpoint['nat_bitmap_bytes']
        assert len(state.sit_bitmap) == state.checkpoint['sit_bitmap_bytes']
        root = state.nat_journal.get(3) or nat_entry(image.block(state.nat_location(0)), 27)
        assert root['ino'] == 3
        assert state.sb.main_blkaddr <= root['block'] < state.sb.block_count
        seg, bit = divmod(root['block'] - state.sb.main_blkaddr, 512)
        sit = state.sit_journal.get(seg) or sit_entry(image.block(state.sit_location(seg // 55)), seg % 55 * 74)
        assert sit['map'][bit // 8] & (0x80 >> (bit % 8))
        raw = bytearray(image.block(state.checkpoint['address']))
        raw[24] ^= 1
        with pytest.raises(EvidenceError, match='checksum'):
            checkpoint_header(raw)


def test_native_image_truncation_is_rejected(native_image, tmp_path):
    from f2af.parser.state import resolve
    path = tmp_path / 'truncated.img'
    path.write_bytes(native_image.read_bytes()[:8192])
    with ImageReader(path) as image, pytest.raises(EvidenceError) as caught:
        resolve(image)
    assert caught.value.kind == 'truncated'


def test_superblock_checksum_and_bounded_decode(native_image):
    from f2af.parser.layout import crc32, parse_superblock
    with ImageReader(native_image) as image:
        raw = bytearray(image.read(1024, 3072))
    struct.pack_into('<I', raw, 2180, int.from_bytes(raw[2180:2184], 'little') | 2048)
    struct.pack_into('<I', raw, 32, 3068)
    struct.pack_into('<I', raw, 3068, crc32(raw[:3068]))
    assert parse_superblock(raw).feature & 2048
    raw[124] ^= 1
    with pytest.raises(EvidenceError, match='checksum'):
        parse_superblock(raw)
    with pytest.raises(EvidenceError) as caught:
        parse_superblock(raw[:100])
    assert caught.value.kind == 'truncated'


def test_checkpoint_fallback_and_both_corrupt_rejection(native_image, tmp_path):
    from f2af.parser.state import resolve
    with ImageReader(native_image) as image:
        state = resolve(image)
        address = state.checkpoint['address']
        cp_base = state.sb.cp_blkaddr
        usable_pack = image.read(address * 4096, state.checkpoint['total_blocks'] * 4096)
    path = tmp_path / 'damaged.img'
    shutil.copyfile(native_image, path)
    with path.open('r+b') as stream:
        # mkfs's initial older CP has no usable node summaries. Construct a
        # second complete valid pack before testing interruption fallback.
        stream.seek((cp_base + 512) * 4096)
        stream.write(usable_pack)
        stream.seek(address * 4096 + 24)
        stream.write(b'\xff\xff\xff\xff')
    with ImageReader(path) as image:
        fallback = resolve(image)
        assert fallback.checkpoint['pack'] == 1
        assert any(n['code'] == 'CHECKPOINT_FALLBACK' for n in fallback.notices)
        assert any(c['kind'] == 'checkpoint' and not c['valid'] for c in fallback.candidates)
    with path.open('r+b') as stream:
        stream.seek((cp_base + 512) * 4096 + 24)
        stream.write(b'\xff\xff\xff\xff')
    with ImageReader(path) as image, pytest.raises(EvidenceError, match='Neither checkpoint'):
        resolve(image)


def test_version_bitmaps_select_alternate_copies(native_image, tmp_path):
    from f2af.parser.layout import crc32
    from f2af.parser.state import resolve
    with ImageReader(native_image) as image:
        original = resolve(image)
        cp = original.checkpoint
        raw = bytearray(image.block(cp['address']))
        # Native default mkfs uses the non-payload bitmap arrangement.
        assert not original.sb.cp_payload and not cp['flags'] & 0x400
        sit_at, nat_at = 192, 192 + cp['sit_bitmap_bytes']
        raw[sit_at] ^= 0x80
        raw[nat_at] ^= 0x80
        struct.pack_into('<I', raw, cp['checksum_offset'], crc32(raw[:cp['checksum_offset']]))
    path = tmp_path / 'bitmap.img'
    shutil.copyfile(native_image, path)
    with path.open('r+b') as stream:
        stream.seek(cp['address'] * 4096)
        stream.write(raw)
    with ImageReader(path) as image:
        changed = resolve(image)
        assert abs(changed.nat_location(0) - original.nat_location(0)) == 512
        assert abs(changed.sit_location(0) - original.sit_location(0)) == original.sb.segment_count_sit // 2 * 512
        assert changed.nat_location(1) == original.nat_location(1)
        with pytest.raises(EvidenceError):
            changed.nat_location(original.sb.segment_count_nat // 2 * 512)


def test_journal_bounds_and_override_decode(native_image):
    from f2af.parser.state import _journal, resolve
    with ImageReader(native_image) as image:
        state = resolve(image)
        raw = bytearray(507)
        struct.pack_into('<HI BII', raw, 0, 1, 3, 9, 3, state.sb.main_blkaddr)
        journal = _journal(state, raw, 100, 'NAT')
        assert journal[3]['version'] == 9
        assert journal[3]['block'] == state.sb.main_blkaddr
        assert journal[3]['source']['offset'] == 106
        struct.pack_into('<H', raw, 0, 39)
        with pytest.raises(EvidenceError, match='exceeds'):
            _journal(state, raw, 100, 'NAT')


def test_checkpoint_crc_covers_bytes_after_early_checksum(native_image):
    from f2af.parser.layout import checkpoint_header, crc32
    from f2af.parser.state import resolve
    with ImageReader(native_image) as image:
        state = resolve(image)
        raw = bytearray(image.block(state.checkpoint['address']))
    struct.pack_into('<I', raw, 164, 192)
    computed = crc32(raw[196:], crc32(raw[:192]))
    struct.pack_into('<I', raw, 192, computed)
    assert checkpoint_header(raw)['checksum_offset'] == 192
    raw[4000] ^= 1
    with pytest.raises(EvidenceError, match='checksum'):
        checkpoint_header(raw)
    struct.pack_into('<I', raw, 164, 4093)
    with pytest.raises(EvidenceError, match='offset'):
        checkpoint_header(raw)


def test_sit_journal_decodes_bitmap_and_rejects_duplicate_keys(native_image):
    from f2af.parser.state import _journal, resolve
    with ImageReader(native_image) as image:
        state = resolve(image)
        raw = bytearray(507)
        struct.pack_into('<HIH64sQ', raw, 0, 1, 0, 1, b'\x80' + bytes(63), 42)
        entry = _journal(state, raw, 0, 'SIT')[0]
        assert entry['count'] == 1 and entry['mtime'] == 42
        assert entry['map'] == b'\x80' + bytes(63)
        raw[80:158] = raw[2:80]
        struct.pack_into('<H', raw, 0, 2)
        with pytest.raises(EvidenceError, match='Duplicate'):
            _journal(state, raw, 0, 'SIT')
