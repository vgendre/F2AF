"""
tests/conftest.py
=================
Shared fixtures for the f2af test suite using correct F2FS superblock offsets.
"""

# ── Hardware-integration skip guard ────────────────────────────────────────
# Integration tests need root + mkfs.f2fs. Skip cleanly instead of erroring.
import os
import platform
import shutil
import struct
from pathlib import Path

import pytest

from f2af.parser.image import F2FSImage

_NEED_HW = pytest.mark.skipif(
    not (platform.system() == "Linux" and os.geteuid() == 0 and shutil.which("mkfs.f2fs")),
    reason="Integration tests require Linux + root + f2fs-tools (mkfs.f2fs)",
)

F2FS_MAGIC = 0xF2F52010
IMAGE_SIZE_MB = 64
IMAGE_BYTES = IMAGE_SIZE_MB * 1024 * 1024
BLKSIZE = 4096
TOTAL_BLOCKS = IMAGE_BYTES // BLKSIZE  # 16384

# All offsets are from the START of the file (SB is at byte 1024)
SB = 1024


def _build_mock_image(path: Path, seed: int = 0):
    """Write a minimal, internally-consistent mock F2FS image."""
    import random

    rng = random.Random(seed)
    data = bytearray(rng.getrandbits(8) for _ in range(IMAGE_BYTES))

    # -- Superblock fields (offsets relative to file start = SB + field_offset) --
    struct.pack_into("<I", data, SB + 0, F2FS_MAGIC)
    struct.pack_into("<HH", data, SB + 4, 1, 1)  # major/minor
    struct.pack_into("<I", data, SB + 8, 9)  # log_sectorsize
    struct.pack_into("<I", data, SB + 12, 3)  # log_sectors_per_block
    struct.pack_into("<I", data, SB + 16, 12)  # log_blocksize
    struct.pack_into("<I", data, SB + 20, 0)  # log_blocks_per_seg → 2^0=1 blk/seg
    struct.pack_into("<I", data, SB + 24, 1)  # segs_per_sec
    struct.pack_into("<I", data, SB + 28, 1)  # secs_per_zone
    struct.pack_into("<I", data, SB + 32, 0)  # checksum_offset
    struct.pack_into("<Q", data, SB + 36, TOTAL_BLOCKS)  # block_count
    struct.pack_into("<I", data, SB + 44, 4)  # section_count
    struct.pack_into("<I", data, SB + 48, TOTAL_BLOCKS)  # segment_count
    struct.pack_into("<I", data, SB + 52, 2)  # segment_count_ckpt → pack0@1, pack1@2
    struct.pack_into("<I", data, SB + 56, 2)  # segment_count_sit  → SIT@3,4
    struct.pack_into("<I", data, SB + 60, 2)  # segment_count_nat  → NAT@5,6
    struct.pack_into("<I", data, SB + 64, 2)  # segment_count_ssa  → SSA@7,8
    struct.pack_into("<I", data, SB + 68, TOTAL_BLOCKS - 9)  # segment_count_main
    struct.pack_into("<I", data, SB + 72, 0)  # segment0_blkaddr
    struct.pack_into("<I", data, SB + 76, 1)  # cp_blkaddr  → block 1
    struct.pack_into("<I", data, SB + 80, 3)  # sit_blkaddr → block 3
    struct.pack_into("<I", data, SB + 84, 5)  # nat_blkaddr → block 5
    struct.pack_into("<I", data, SB + 88, 7)  # ssa_blkaddr → block 7
    struct.pack_into("<I", data, SB + 92, 9)  # main_blkaddr → block 9

    # Zero-fill NAT blocks (blocks 5 and 6) so that NAT entries are null
    # (version=0, ino=0, block_addr=0).  This lets T1 (NATManipulation) find
    # null entries for hiding, matching real freshly-formatted F2FS behaviour
    # where unallocated NIDs have all-zero entries.
    nat_start = 5 * BLKSIZE
    nat_bytes = 2 * BLKSIZE  # segment_count_nat=2, log_blocks_per_seg=0 → 2 blocks
    data[nat_start : nat_start + nat_bytes] = b"\x00" * nat_bytes

    # Zero-fill main area block 0 (block 9 = main_blkaddr) so D1/D3 detectors
    # see a clean i_addr region (all NULL_ADDR zeros) as baseline.
    # On real F2FS images, the root inode page at main_blkaddr has zeros in
    # all unused i_addr[] slots (only a few block addresses are populated).
    main_blk_start = 9 * BLKSIZE
    data[main_blk_start : main_blk_start + BLKSIZE] = b"\x00" * BLKSIZE

    # Zero-fill orphan block (block 2 = cp_blkaddr+1) so T4/D2 orphan tests
    # start from a clean baseline (count=0, all slots zero).
    orphan_blk_start = 2 * BLKSIZE
    data[orphan_blk_start : orphan_blk_start + BLKSIZE] = b"\x00" * BLKSIZE

    path.write_bytes(bytes(data))


@pytest.fixture(scope="session")
def mock_image_path(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("images") / "test_ref.img"
    _build_mock_image(p, seed=0)
    return p


@pytest.fixture
def writable_image(tmp_path, mock_image_path) -> F2FSImage:
    import shutil

    img_path = tmp_path / "test.img"
    shutil.copy(mock_image_path, img_path)
    img = F2FSImage(img_path, writable=True, seed=0)
    yield img
    img.close()


# ── Integration fixture stub (skips cleanly without hardware) ───────────────
@pytest.fixture
def real_writable_image(tmp_path):
    """Provide a real mkfs.f2fs image, or skip if hardware unavailable."""
    import os
    import platform

    if not (platform.system() == "Linux" and os.geteuid() == 0 and shutil.which("mkfs.f2fs")):
        pytest.skip("Requires Linux + root + f2fs-tools")
    img = tmp_path / "real.img"
    import subprocess

    subprocess.run(
        ["dd", "if=/dev/zero", f"of={img}", "bs=1M", "count=64"], check=True, capture_output=True
    )
    subprocess.run(
        ["mkfs.f2fs", "-f", "-l", "f2af_test", str(img)], check=True, capture_output=True
    )
    image = F2FSImage(img, writable=True, seed=0)
    yield image
    image.close()
