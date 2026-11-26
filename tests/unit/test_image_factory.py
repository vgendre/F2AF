"""
tests/unit/test_image_factory.py
==================================
Unit tests for experiments.image_factory.

MockImageFactory tests run on all platforms.
RealImageFactory tests are skipped on non-Linux or without mkfs.f2fs.
"""

import platform
import shutil
import struct
from unittest.mock import patch

import pytest

from experiments.image_factory import (
    MockImageFactory,
    _sha256_file,
    fsck_image,
    simulate_power_loss,
)

F2FS_MAGIC = 0xF2F52010
IS_LINUX = platform.system() == "Linux"
HAS_MKFS = bool(shutil.which("mkfs.f2fs"))


class TestMockImageFactory:
    """Cross-platform tests using MockImageFactory."""

    @pytest.fixture
    def factory(self, tmp_path):
        return MockImageFactory(tmp_path / "images")

    def test_creates_output_directory(self, tmp_path):
        out = tmp_path / "new_dir"
        assert not out.exists()
        MockImageFactory(out)
        assert out.exists()

    def test_create_produces_correct_size(self, factory):
        path = factory.create(size_mb=4, seed=0, index=0)
        assert path.stat().st_size == 4 * 1024 * 1024

    def test_create_has_f2fs_magic(self, factory):
        path = factory.create(size_mb=4, seed=0, index=0)
        magic = struct.unpack_from("<I", path.read_bytes(), 1024)[0]
        assert magic == F2FS_MAGIC

    def test_create_is_parseable_by_f2fs_image(self, factory):
        from f2af.parser.image import F2FSImage

        path = factory.create(size_mb=4, seed=42, index=0)
        with F2FSImage(path) as img:
            assert img.sb.magic == F2FS_MAGIC

    @pytest.mark.parametrize("seed", [0, 1, 42, 999])
    def test_same_seed_same_magic_position(self, factory, seed):
        """F2FS magic must always appear at offset 1024 regardless of seed."""
        path = factory.create(size_mb=4, seed=seed, index=0)
        magic = struct.unpack_from("<I", path.read_bytes(), 1024)[0]
        assert magic == F2FS_MAGIC

    def test_deterministic_content_with_same_seed(self, tmp_path):
        f1 = MockImageFactory(tmp_path / "a")
        f2 = MockImageFactory(tmp_path / "b")
        p1 = f1.create(size_mb=4, seed=77, index=0)
        p2 = f2.create(size_mb=4, seed=77, index=0)
        # Same seed + same index → identical file content
        assert p1.read_bytes() == p2.read_bytes()

    def test_different_seeds_different_content(self, factory):
        p1 = factory.create(size_mb=40, seed=1, index=0)
        p2 = factory.create(size_mb=40, seed=2, index=1)
        # Different seeds → different random bytes starting at block 10
        # (offset >= 10*4096=40960). Blocks 0-9 are zeroed: blocks 0-8 are
        # metadata, block 9 (main_blkaddr inode node page) must stay clean for T5.
        MAIN_START = 10 * 4096  # 40960
        assert (
            p1.read_bytes()[MAIN_START : MAIN_START + 100]
            != p2.read_bytes()[MAIN_START : MAIN_START + 100]
        )

    def test_index_in_filename(self, factory):
        path = factory.create(size_mb=4, seed=0, index=7)
        assert "007" in path.name

    def test_different_sizes(self, factory):
        for mb in [4, 8, 16]:
            path = factory.create(size_mb=mb, seed=0, index=0)
            assert path.stat().st_size == mb * 1024 * 1024


class TestSHA256Helper:
    def test_sha256_of_empty_ish_file(self, tmp_path):
        p = tmp_path / "test.bin"
        p.write_bytes(b"\x00" * 1024)
        h = _sha256_file(p)
        assert len(h) == 64
        assert h.isalnum()

    def test_sha256_consistent(self, tmp_path):
        p = tmp_path / "test.bin"
        p.write_bytes(b"hello world")
        assert _sha256_file(p) == _sha256_file(p)

    def test_different_content_different_hash(self, tmp_path):
        p1 = tmp_path / "a.bin"
        p2 = tmp_path / "b.bin"
        p1.write_bytes(b"content A")
        p2.write_bytes(b"content B")
        assert _sha256_file(p1) != _sha256_file(p2)


class TestSimulatePowerLoss:
    def test_creates_truncated_copy(self, tmp_path):
        # Create a small test file
        src = tmp_path / "disk.img"
        src.write_bytes(b"\x00" * (100 * 4096))  # 100 blocks
        trunc = simulate_power_loss(src, truncate_at_block=50)
        assert trunc.exists()
        assert trunc.stat().st_size == 50 * 4096
        assert trunc != src  # original untouched

    def test_original_unchanged(self, tmp_path):
        src = tmp_path / "disk.img"
        data = b"\xab" * (20 * 4096)
        src.write_bytes(data)
        simulate_power_loss(src, truncate_at_block=10)
        assert src.read_bytes() == data


class TestFsckImage:
    @pytest.mark.skipif(not HAS_MKFS, reason="fsck.f2fs not installed")
    def test_fsck_returns_tuple(self, tmp_path):
        # Use a real image for fsck test
        from experiments.image_factory import RealImageFactory

        factory = RealImageFactory(tmp_path)
        path = factory.create(size_mb=64, seed=0, index=0)
        success, output = fsck_image(path)
        assert isinstance(success, bool)
        assert isinstance(output, str)

    def test_fsck_graceful_when_not_installed(self, tmp_path):
        p = tmp_path / "fake.img"
        p.write_bytes(b"\x00" * 4096)
        with patch("subprocess.run", side_effect=FileNotFoundError):
            success, output = fsck_image(p)
        assert success is False
        assert "not found" in output.lower() or "fsck" in output.lower()


@pytest.mark.skipif(not IS_LINUX, reason="RealImageFactory requires Linux")
@pytest.mark.skipif(not HAS_MKFS, reason="mkfs.f2fs not installed")
class TestRealImageFactory:
    """Integration tests — skipped unless Linux + mkfs.f2fs."""

    @pytest.fixture
    def factory(self, tmp_path):
        from experiments.image_factory import RealImageFactory

        return RealImageFactory(tmp_path / "real_images")

    def test_creates_valid_f2fs_image(self, factory):
        path = factory.create(size_mb=64, seed=42, index=0)
        assert path.exists()
        from f2af.parser.image import F2FSImage

        with F2FSImage(path) as img:
            assert img.sb.magic == F2FS_MAGIC

    def test_provenance_file_written(self, factory):
        path = factory.create(size_mb=64, seed=0, index=0)
        prov = path.with_suffix(".provenance.json")
        assert prov.exists()
        import json

        data = json.loads(prov.read_text())
        assert "sha256" in data
        assert len(data["sha256"]) == 64

    def test_create_batch_produces_n_images(self, factory):
        paths = factory.create_batch(size_mb=64, n=3, seed_base=0)
        assert len(paths) == 3
        for p in paths:
            assert p.exists()
