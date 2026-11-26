"""
tests/test_dataset_generator.py
=================================
Unit tests for f2af.dataset.generator.DatasetGenerator.

Uses mock F2FS images to avoid requiring mkfs.f2fs or Linux.
ISO/IEC 27042: tests verify that identical seeds produce identical outputs.
"""

import json
import shutil
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from f2af.dataset.generator import DatasetGenerator
from f2af.techniques.nat_manipulation import NATManipulation
from f2af.techniques.sit_slack import SITSlack


@pytest.fixture
def gen_dir(tmp_path) -> Path:
    return tmp_path / "dataset"


@pytest.fixture
def generator(gen_dir) -> DatasetGenerator:
    return DatasetGenerator(gen_dir, seed=42, size_mb=4)


class TestDatasetGeneratorInit:
    def test_output_dir_created(self, gen_dir):
        DatasetGenerator(gen_dir, seed=0, size_mb=4)
        assert gen_dir.exists()
        assert (gen_dir / "images").exists()

    def test_seed_stored(self, gen_dir):
        g = DatasetGenerator(gen_dir, seed=99)
        assert g.seed == 99

    def test_rng_is_seeded_not_os_urandom(self, gen_dir):
        """ISO/IEC 27042: RNG must be a seeded random.Random, not os.urandom."""
        import random

        g = DatasetGenerator(gen_dir, seed=7)
        assert isinstance(g.rng, random.Random)
        # Two generators with the same seed produce the same sequence
        g2 = DatasetGenerator(gen_dir, seed=7, size_mb=4)
        vals1 = [g.rng.getrandbits(32) for _ in range(5)]
        vals2 = [g2.rng.getrandbits(32) for _ in range(5)]
        assert vals1 == vals2, "Same seed must produce identical RNG sequence"


class TestMockImageCreation:
    def test_mock_image_has_correct_size(self, generator, tmp_path):
        img = tmp_path / "test.img"
        generator._create_mock_image(img)
        assert img.stat().st_size == generator.size_mb * 1024 * 1024

    def test_mock_image_has_f2fs_magic(self, generator, tmp_path):
        img = tmp_path / "magic.img"
        generator._create_mock_image(img)
        raw = img.read_bytes()
        magic = struct.unpack_from("<I", raw, 1024)[0]
        assert magic == 0xF2F52010

    def test_mock_image_parseable(self, generator, tmp_path, mock_image_path):
        """Generated mock image must be openable by F2FSImage."""
        from f2af.parser.image import F2FSImage

        img = tmp_path / "parseable.img"
        generator._create_mock_image(img)
        with F2FSImage(img) as f:
            assert f.sb.magic == 0xF2F52010


class TestArtifactInjection:
    def test_inject_returns_ground_truth_record(self, generator, tmp_path, mock_image_path):
        shutil.copy(mock_image_path, tmp_path / "inj.img")
        from f2af.parser.image import F2FSImage

        with F2FSImage(tmp_path / "inj.img", writable=True) as img:
            record = generator.inject_artifact(img, NATManipulation, 16, "pw")
        assert record["technique"] == "NATManipulation"
        assert record["region"] == "NAT"
        assert record["payload_len"] == 16
        assert len(record["payload_sha256"]) == 64
        assert record["passphrase"] == "REDACTED"

    def test_inject_is_deterministic(self, gen_dir, tmp_path, mock_image_path):
        """Same seed → same payload SHA-256 (ISO/IEC 27042)."""
        results = []
        for _ in range(2):
            shutil.copy(mock_image_path, tmp_path / "det.img")
            g = DatasetGenerator(gen_dir, seed=42)
            from f2af.parser.image import F2FSImage

            with F2FSImage(tmp_path / "det.img", writable=True) as img:
                rec = g.inject_artifact(img, NATManipulation, 16, "pw")
            results.append(rec["payload_sha256"])
        assert results[0] == results[1], "Same seed must produce same payload hash"


class TestGenerateDataset:
    def test_generate_creates_label_file(self, generator, mock_image_path):
        with patch.object(generator, "create_blank_image") as mock_create:
            mock_create.side_effect = lambda i: _copy_mock(
                mock_image_path, generator.output_dir / "images" / f"f2af_dataset_{i:03d}.img"
            )
            generator.generate([NATManipulation], n_images=2, payload_len=8)

        labels = generator.output_dir / "dataset_labels.json"
        assert labels.exists()
        data = json.loads(labels.read_text())
        assert len(data) == 2

    def test_generate_schema_version_present(self, generator, mock_image_path):
        with patch.object(generator, "create_blank_image") as mock_create:
            mock_create.side_effect = lambda i: _copy_mock(
                mock_image_path, generator.output_dir / "images" / f"f2af_dataset_{i:03d}.img"
            )
            records = generator.generate([NATManipulation], n_images=1, payload_len=8)

        assert records[0]["schema_version"] == DatasetGenerator.DATASET_SCHEMA_VERSION

    def test_generate_records_sha256(self, generator, mock_image_path):
        with patch.object(generator, "create_blank_image") as mock_create:
            mock_create.side_effect = lambda i: _copy_mock(
                mock_image_path, generator.output_dir / "images" / f"f2af_dataset_{i:03d}.img"
            )
            records = generator.generate([NATManipulation], n_images=1, payload_len=8)

        assert len(records[0]["sha256"]) == 64  # SHA-256 hex digest

    def test_generate_records_seed(self, generator, mock_image_path):
        with patch.object(generator, "create_blank_image") as mock_create:
            mock_create.side_effect = lambda i: _copy_mock(
                mock_image_path, generator.output_dir / "images" / f"f2af_dataset_{i:03d}.img"
            )
            records = generator.generate([NATManipulation], n_images=1, payload_len=8)

        assert records[0]["seed"] == generator.seed


def _copy_mock(src: Path, dst: Path) -> Path:
    """Helper: copy mock image to dataset images directory."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src, dst)
    return dst


class TestPhase2Schema:
    def test_generate_records_phase2_technique_metadata(self, generator, mock_image_path):
        with patch.object(generator, "create_blank_image") as mock_create:
            mock_create.side_effect = lambda i: _copy_mock(
                mock_image_path, generator.output_dir / "images" / f"f2af_dataset_{i:03d}.img"
            )
            records = generator.generate(
                [NATManipulation, SITSlack],
                n_images=1,
                payload_len=8,
            )

        rec = records[0]
        assert rec["schema_version"] == "2.0"
        assert rec["phase"] == "phase2_tifs_benchmark"
        assert rec["technique_count"] == 2
        assert rec["techniques"] == ["NATManipulation", "SITSlack"]
        assert rec["artifact_count"] == 2

        by_name = {a["technique"]: a for a in rec["artifacts"]}
        assert by_name["NATManipulation"]["requires_population"] is False
        assert by_name["SITSlack"]["requires_population"] is False
