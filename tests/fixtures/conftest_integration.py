"""
tests/fixtures/conftest_integration.py
========================================
Shared fixtures for integration tests.

Integration tests require:
  - Linux operating system
  - f2fs-tools package  (apt-get install f2fs-tools)
  - sleuthkit package   (apt-get install sleuthkit)
  - Root privileges     (sudo pytest -m integration)

Mark tests with @pytest.mark.integration to use these fixtures.
Tests are automatically skipped on non-Linux platforms or without root.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from f2af.parser.image import F2FSImage

# ---------------------------------------------------------------------------
# Platform / privilege guards
# ---------------------------------------------------------------------------

IS_LINUX = platform.system() == "Linux"
IS_ROOT = os.geteuid() == 0 if IS_LINUX else False
HAS_MKFS = bool(shutil.which("mkfs.f2fs"))
HAS_FSCK = bool(shutil.which("fsck.f2fs"))
HAS_TSK = bool(shutil.which("fls"))

SKIP_NO_LINUX = pytest.mark.skipif(
    not IS_LINUX, reason="Requires Linux (not available on this platform)"
)
SKIP_NO_ROOT = pytest.mark.skipif(
    not IS_ROOT, reason="Requires root privileges (run: sudo pytest -m integration)"
)
SKIP_NO_MKFS = pytest.mark.skipif(
    not HAS_MKFS, reason="Requires mkfs.f2fs (apt-get install f2fs-tools)"
)
SKIP_NO_TSK = pytest.mark.skipif(
    not HAS_TSK, reason="Requires sleuthkit (apt-get install sleuthkit)"
)


# ---------------------------------------------------------------------------
# Session-scoped real F2FS image (created once, shared read-only)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def real_f2fs_image_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """
    Create one real 64 MiB F2FS image for the entire test session.

    Skipped if not Linux, no root, or no mkfs.f2fs.
    Image is created with a deterministic zero-fill + mkfs.f2fs.
    """
    if not IS_LINUX:
        pytest.skip("Real F2FS image requires Linux")
    if not HAS_MKFS:
        pytest.skip("mkfs.f2fs not found — install f2fs-tools")

    img_dir = tmp_path_factory.mktemp("real_images")
    img_path = img_dir / "f2af_real_64mb.img"

    # Create zero-filled image
    subprocess.run(
        ["dd", "if=/dev/zero", f"of={img_path}", "bs=1M", "count=64", "status=none"], check=True
    )
    # Format as F2FS
    subprocess.run(
        ["mkfs.f2fs", "-f", "-l", "f2af_test", str(img_path)], check=True, capture_output=True
    )

    sha256 = hashlib.sha256(img_path.read_bytes()).hexdigest()
    print(f"\nReal F2FS image: {img_path} SHA-256={sha256[:16]}...")
    return img_path


@pytest.fixture
def real_writable_image(tmp_path: Path, real_f2fs_image_path: Path) -> F2FSImage:
    """
    Per-test writable copy of the real F2FS image.
    Each test gets a fresh copy so writes do not bleed between tests.
    """
    img_path = tmp_path / "test_real.img"
    shutil.copy(real_f2fs_image_path, img_path)
    img = F2FSImage(img_path, writable=True, seed=42)
    yield img
    img.close()


# ---------------------------------------------------------------------------
# Mock image fixture (fast, cross-platform, no root)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def mock_image_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Session-scoped mock F2FS image for unit tests."""
    img_dir = tmp_path_factory.mktemp("mock_images")
    img_path = img_dir / "mock_f2af_64mb.img"
    _build_mock_image(img_path, seed=0)
    return img_path


@pytest.fixture
def writable_image(tmp_path: Path, mock_image_path: Path) -> F2FSImage:
    """Per-test writable copy of the mock image."""
    img_path = tmp_path / "test_mock.img"
    shutil.copy(mock_image_path, img_path)
    img = F2FSImage(img_path, writable=True, seed=0)
    yield img
    img.close()


def _build_mock_image(path: Path, seed: int = 0) -> None:
    """Build a minimal mock F2FS image with correct superblock fields."""
    import random

    F2FS_MAGIC = 0xF2F52010
    size_bytes = 64 * 1024 * 1024
    total_blks = size_bytes // 4096
    rng = random.Random(seed)
    data = bytearray(rng.getrandbits(8) for _ in range(size_bytes))
    SB = 1024

    struct.pack_into("<I", data, SB + 0, F2FS_MAGIC)
    struct.pack_into("<HH", data, SB + 4, 1, 1)
    struct.pack_into("<I", data, SB + 8, 9)
    struct.pack_into("<I", data, SB + 12, 3)
    struct.pack_into("<I", data, SB + 16, 12)
    struct.pack_into("<I", data, SB + 20, 0)
    struct.pack_into("<I", data, SB + 24, 1)
    struct.pack_into("<I", data, SB + 28, 1)
    struct.pack_into("<I", data, SB + 32, 0)
    struct.pack_into("<Q", data, SB + 36, total_blks)
    struct.pack_into("<I", data, SB + 44, 4)
    struct.pack_into("<I", data, SB + 48, total_blks)
    struct.pack_into("<I", data, SB + 52, 2)
    struct.pack_into("<I", data, SB + 56, 2)
    struct.pack_into("<I", data, SB + 60, 2)
    struct.pack_into("<I", data, SB + 64, 2)
    struct.pack_into("<I", data, SB + 68, total_blks - 9)
    struct.pack_into("<I", data, SB + 72, 0)
    struct.pack_into("<I", data, SB + 76, 1)
    struct.pack_into("<I", data, SB + 80, 3)
    struct.pack_into("<I", data, SB + 84, 5)
    struct.pack_into("<I", data, SB + 88, 7)
    struct.pack_into("<I", data, SB + 92, 9)
    path.write_bytes(bytes(data))
