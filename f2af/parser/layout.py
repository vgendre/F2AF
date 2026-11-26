"""Bounded little-endian F2FS disk structures (Linux v6.12, 4 KiB layout).

Offsets follow include/linux/f2fs_fs.h; checkpoint checksum coverage follows
fs/f2fs/checkpoint.c:f2fs_checkpoint_chksum. CRC uses Linux's non-complemented
crc32_le convention, including the F2FS magic seed for metadata.
"""
from __future__ import annotations

import binascii
from dataclasses import dataclass
from typing import Any

from ..evidence_io.image import EvidenceError

BLOCK = 4096
MAGIC = 0xF2F52010
NAT_ENTRIES = 455
SIT_ENTRIES = 55
FEATURE_NAMES = {
    1: 'encryption', 2: 'zoned', 4: 'atomic_write', 8: 'extra_attr',
    16: 'project_quota', 32: 'inode_checksum', 64: 'flexible_inline_xattr',
    128: 'quota_ino', 256: 'inode_crtime', 512: 'lost_found',
    1024: 'verity', 2048: 'sb_checksum', 4096: 'casefold',
    8192: 'compression', 16384: 'read_only',
}


def _bounded(raw: bytes, offset: int, length: int) -> bytes:
    if not isinstance(offset, int) or offset < 0:
        raise EvidenceError('Invalid structure offset.')
    if offset + length > len(raw):
        raise EvidenceError('Truncated disk structure.', 'truncated', offset)
    return raw[offset:offset + length]


def u16(raw: bytes, offset: int) -> int:
    return int.from_bytes(_bounded(raw, offset, 2), 'little')


def u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(_bounded(raw, offset, 4), 'little')


def u64(raw: bytes, offset: int) -> int:
    return int.from_bytes(_bounded(raw, offset, 8), 'little')


def bit_msb(raw: bytes, index: int) -> int:
    if not isinstance(index, int) or index < 0:
        raise EvidenceError('Invalid bitmap index.')
    return (_bounded(raw, index // 8, 1)[0] >> (7 - index % 8)) & 1


def crc32(raw: bytes, seed: int = MAGIC) -> int:
    return (binascii.crc32(raw, (seed & 0xFFFFFFFF) ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def newer(a: int, b: int) -> bool:
    return 0 < ((a - b) & ((1 << 64) - 1)) < (1 << 63)


def nat_entry(raw: bytes, offset: int = 0) -> dict:
    record = _bounded(raw, offset, 9)
    return {'version': record[0], 'ino': u32(record, 1), 'block': u32(record, 5)}


def sit_entry(raw: bytes, offset: int = 0) -> dict:
    record = _bounded(raw, offset, 74)
    value = u16(record, 0)
    return {'count': value & 1023, 'type': value >> 10, 'map': bytes(record[2:66]), 'mtime': u64(record, 66)}


@dataclass
class Superblock:
    raw: bytes
    offset: int
    fields: dict[str, Any]

    def __getattr__(self, name: str) -> Any:
        try:
            return self.fields[name]
        except KeyError:
            raise AttributeError(name) from None


def parse_superblock(raw: bytes, offset: int = 0) -> Superblock:
    raw = bytes(_bounded(raw, 0, 3072))
    if u32(raw, 0) != MAGIC:
        raise EvidenceError('Invalid F2FS superblock magic.', offset=offset)
    fields: dict[str, Any] = {'magic': MAGIC, 'major': u16(raw, 4), 'minor': u16(raw, 6)}
    names: tuple[str, ...] = ('log_sectorsize', 'log_sectors_per_block', 'log_blocksize',
                              'log_blocks_per_seg', 'segs_per_sec', 'secs_per_zone', 'checksum_offset')
    fields.update({name: u32(raw, 8 + 4 * i) for i, name in enumerate(names)})
    fields['block_count'] = u64(raw, 36)
    names = ('section_count', 'segment_count', 'segment_count_ckpt', 'segment_count_sit',
             'segment_count_nat', 'segment_count_ssa', 'segment_count_main',
             'segment0_blkaddr', 'cp_blkaddr', 'sit_blkaddr', 'nat_blkaddr',
             'ssa_blkaddr', 'main_blkaddr', 'root_ino', 'node_ino', 'meta_ino')
    fields.update({name: u32(raw, 44 + 4 * i) for i, name in enumerate(names)})
    fields.update({'uuid': raw[108:124].hex(), 'cp_payload': u32(raw, 1664),
                   'feature': u32(raw, 2180)})
    fields['volume_name'] = raw[124:1148].decode('utf-16-le', 'replace').split('\0', 1)[0]
    fields['devices'] = [
        {'path': raw[2201 + i * 68:2265 + i * 68].split(b'\0', 1)[0].decode('utf-8', 'replace'),
         'segments': u32(raw, 2265 + i * 68)} for i in range(8)
    ]
    fields['features'] = [name for bit, name in FEATURE_NAMES.items() if fields['feature'] & bit]
    if fields['feature'] & 2048:
        if fields['checksum_offset'] != 3068:
            raise EvidenceError('Invalid superblock checksum offset.', offset=offset + 32)
        if u32(raw, 3068) != crc32(raw[:3068]):
            raise EvidenceError('Superblock checksum mismatch.', offset=offset + 3068)
    return Superblock(raw, offset, fields)


def checkpoint_header(raw: bytes) -> dict:
    if len(raw) != BLOCK:
        raise EvidenceError('Incomplete checkpoint block.', 'truncated')
    checksum_offset = u32(raw, 164)
    if not 192 <= checksum_offset <= 4092:
        raise EvidenceError('Checkpoint checksum offset outside [192,4092].')
    computed = crc32(raw[:checksum_offset])
    if checksum_offset < 4092:
        computed = crc32(raw[checksum_offset + 4:], computed)
    if computed != u32(raw, checksum_offset):
        raise EvidenceError('Checkpoint checksum mismatch.', offset=checksum_offset)
    cp = {
        'version': u64(raw, 0), 'user_block_count': u64(raw, 8),
        'valid_block_count': u64(raw, 16), 'reserved_segments': u32(raw, 24),
        'overprovision_segments': u32(raw, 28), 'free_segments': u32(raw, 32),
        'node_segments': [u32(raw, 36 + 4 * i) for i in range(3)],
        'node_offsets': [u16(raw, 68 + 2 * i) for i in range(3)],
        'data_segments': [u32(raw, 84 + 4 * i) for i in range(3)],
        'data_offsets': [u16(raw, 116 + 2 * i) for i in range(3)],
        'flags': u32(raw, 132), 'total_blocks': u32(raw, 136),
        'start_sum': u32(raw, 140), 'valid_nodes': u32(raw, 144),
        'valid_inodes': u32(raw, 148), 'next_free_nid': u32(raw, 152),
        'sit_bitmap_bytes': u32(raw, 156), 'nat_bitmap_bytes': u32(raw, 160),
        'checksum_offset': checksum_offset, 'elapsed_time': u64(raw, 168),
        'alloc_type': list(raw[176:192]), 'checksum': computed,
    }
    return cp
