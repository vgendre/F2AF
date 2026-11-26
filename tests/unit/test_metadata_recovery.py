"""
Unit tests for f2af.analysis.metadata_recovery
"""

import struct
from types import SimpleNamespace

from f2af.analysis.metadata_recovery import (
    _FOOTER_FMT,
    _FOOTER_OFFSET,
    _OFF_ATIME,
    _OFF_ATIME_NSEC,
    _OFF_BLOCKS,
    _OFF_CTIME,
    _OFF_CTIME_NSEC,
    _OFF_FLAGS,
    _OFF_GID,
    _OFF_LINKS,
    _OFF_MODE,
    _OFF_MTIME,
    _OFF_MTIME_NSEC,
    _OFF_NAME,
    _OFF_NAMELEN,
    _OFF_PINO,
    _OFF_SIZE,
    _OFF_UID,
    F2FS_BLKSIZE,
    _dt,
    _file_type,
    _mode_str,
    _parse_inode_block,
    _segment_valid,
    recover_metadata,
)


def _make_inode_block(
    nid,
    mode=0o100644,
    uid=1000,
    gid=1000,
    size=1024,
    mtime_s=1700000000,
    ctime_s=1700000010,
    atime_s=1699999000,
    name=b"file.txt",
    mtime_ns=0,
    ctime_ns=0,
    atime_ns=0,
):
    raw = bytearray(F2FS_BLKSIZE)
    struct.pack_into("<H", raw, _OFF_MODE, mode)
    struct.pack_into("<I", raw, _OFF_UID, uid)
    struct.pack_into("<I", raw, _OFF_GID, gid)
    struct.pack_into("<I", raw, _OFF_LINKS, 1)
    struct.pack_into("<Q", raw, _OFF_SIZE, size)
    struct.pack_into("<Q", raw, _OFF_BLOCKS, size // 512 + 1)
    struct.pack_into("<Q", raw, _OFF_ATIME, atime_s)
    struct.pack_into("<Q", raw, _OFF_CTIME, ctime_s)
    struct.pack_into("<Q", raw, _OFF_MTIME, mtime_s)
    struct.pack_into("<I", raw, _OFF_ATIME_NSEC, atime_ns)
    struct.pack_into("<I", raw, _OFF_CTIME_NSEC, ctime_ns)
    struct.pack_into("<I", raw, _OFF_MTIME_NSEC, mtime_ns)
    struct.pack_into("<I", raw, _OFF_FLAGS, 0)
    struct.pack_into("<I", raw, _OFF_PINO, 3)
    struct.pack_into("<H", raw, _OFF_NAMELEN, len(name))
    raw[_OFF_NAME : _OFF_NAME + len(name)] = name
    struct.pack_into(_FOOTER_FMT, raw, _FOOTER_OFFSET, nid, nid, 1, 12345, 0)
    return bytes(raw)


class TestParseInodeBlock:
    def test_valid_regular_file(self):
        raw = _make_inode_block(100, name=b"hello.txt")
        rec = _parse_inode_block(raw, 100)
        assert rec is not None
        assert rec.nid == 100
        assert rec.name == "hello.txt"
        assert rec.file_type == "regular"
        assert rec.mode_str == "-rw-r--r--"

    def test_footer_nid_mismatch_rejected(self):
        raw = _make_inode_block(100)
        rec = _parse_inode_block(raw, 200)  # wrong expected NID
        assert rec is None

    def test_footer_not_inode_rejected(self):
        raw = bytearray(_make_inode_block(100))
        # Set a nonzero node offset (direct/indirect node)
        struct.pack_into(_FOOTER_FMT, raw, _FOOTER_OFFSET, 100, 100, 8, 12345, 0)
        rec = _parse_inode_block(bytes(raw), 100)
        assert rec is None

    def test_directory_mode(self):
        raw = _make_inode_block(5, mode=0o040755, name=b"mydir")
        rec = _parse_inode_block(raw, 5)
        assert rec is not None
        assert rec.file_type == "directory"
        assert rec.mode_str == "drwxr-xr-x"

    def test_timestamps_decoded_correctly(self):
        raw = _make_inode_block(10, mtime_s=1700000000, mtime_ns=123456789)
        rec = _parse_inode_block(raw, 10)
        assert rec.mtime_s == 1700000000
        assert rec.mtime_ns == 123456789
        assert "2023" in rec.mtime  # 2023 epoch

    def test_timestomp_anomaly_detected(self):
        # mtime > ctime by more than 1 second = anomaly
        raw = _make_inode_block(20, mtime_s=1700000100, ctime_s=1700000000)
        rec = _parse_inode_block(raw, 20)
        assert rec is not None
        assert "TIMESTOMP" in rec.anomaly.upper() or "timestomping" in rec.anomaly

    def test_no_anomaly_when_ctime_after_mtime(self):
        raw = _make_inode_block(30, mtime_s=1700000000, ctime_s=1700000010)
        rec = _parse_inode_block(raw, 30)
        assert rec is not None
        assert rec.anomaly == ""

    def test_epoch_zero_mtime_anomaly(self):
        raw = _make_inode_block(40, mtime_s=0, ctime_s=1700000010, size=999)
        rec = _parse_inode_block(raw, 40)
        assert rec is not None
        assert "zero" in rec.anomaly.lower() or "epoch" in rec.anomaly.lower()

    def test_utf8_filename(self):
        raw = _make_inode_block(50, name="résumé.pdf".encode())
        rec = _parse_inode_block(raw, 50)
        assert rec is not None
        assert "résumé" in rec.name


class TestHelpers:
    def test_mode_str_regular(self):
        assert _mode_str(0o100644) == "-rw-r--r--"

    def test_mode_str_directory(self):
        assert _mode_str(0o040755) == "drwxr-xr-x"

    def test_mode_str_executable(self):
        assert _mode_str(0o100755) == "-rwxr-xr-x"

    def test_file_type_regular(self):
        assert _file_type(0o100644) == "regular"

    def test_file_type_directory(self):
        assert _file_type(0o040755) == "directory"

    def test_dt_iso8601(self):
        ts = _dt(1700000000, 0)
        assert "2023" in ts
        assert ts.endswith("Z")

    def test_dt_nanoseconds_preserved(self):
        ts = _dt(1700000000, 123456789)
        assert "123456789" in ts


def test_inode_footer_uses_node_offset_not_cold_bit():
    raw = bytearray(_make_inode_block(3, mode=0o040755))
    struct.pack_into(_FOOTER_FMT, raw, _FOOTER_OFFSET, 3, 3, 0, 12345, 0)
    assert _parse_inode_block(bytes(raw), 3) is not None
    struct.pack_into(_FOOTER_FMT, raw, _FOOTER_OFFSET, 3, 3, 8, 12345, 0)
    assert _parse_inode_block(bytes(raw), 3) is None


def test_sit_allocation_uses_target_block_bit_not_segment_count():
    # One valid block elsewhere in the segment must not make this block valid.
    sit = bytearray(F2FS_BLKSIZE)
    struct.pack_into("<H", sit, 0, 1)
    sit[2] = 0x80  # block offset zero is allocated; offset one is not
    state = SimpleNamespace(
        sb=SimpleNamespace(main_blkaddr=100, segment_count_main=1),
        sit_journal={},
        sit_location=lambda _index: 20,
        image=SimpleNamespace(block=lambda _address: bytes(sit)),
    )
    img = SimpleNamespace(state=state)
    assert _segment_valid(img, 100) is True
    assert _segment_valid(img, 101) is False


def test_recovery_uses_derived_nid_and_checkpoint_nat_location():
    nat = bytearray(F2FS_BLKSIZE)
    # NAT owner inode deliberately differs from the NID for this entry.
    struct.pack_into("<BII", nat, 3 * 9, 0, 99, 101)
    inode = _make_inode_block(3, name=b"root")
    sit = bytearray(F2FS_BLKSIZE)
    struct.pack_into("<H", sit, 0, 1)
    sit[2] = 0x40  # block offset one is allocated

    class ImageBlocks:
        def block(self, address):
            return {10: bytes(nat), 20: bytes(sit), 101: inode}[address]

    state = SimpleNamespace(
        sb=SimpleNamespace(main_blkaddr=100, segment_count_main=1, segment_count_nat=2),
        nat_journal={}, sit_journal={}, image=ImageBlocks(),
        nat_location=lambda index: 10 if index == 0 else 11,
        sit_location=lambda _index: 20,
    )
    img = SimpleNamespace(state=state, main_blkaddr=100, read_block=lambda address: ImageBlocks().block(address))
    records = recover_metadata(img, max_nat_blocks=1)
    assert [record.nid for record in records] == [3]
    assert records[0].segment_valid is True
    assert records[0].allocation_status == "allocated"

    # A live NAT reference to a SIT-invalid block is not enough to assert deletion.
    sit[2] = 0
    candidate = recover_metadata(img, max_nat_blocks=1)[0]
    assert candidate.allocation_status == "stale_candidate"
    assert candidate.is_deleted is None
