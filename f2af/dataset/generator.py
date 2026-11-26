"""Synthetic dataset helper, separate from the manuscript's native image factory.

Creates labeled images for controlled tests and future tool evaluation.
The Python payload RNG is seeded, but the Linux mkfs invocation here receives
no deterministic seed, and encryption uses fresh random salts/nonces.
A non-Linux fallback is a mock image for tests, not a formatted native F2FS.
Hashes and provenance aid traceability; they do not establish exact replay,
ISO/IEC 27042 compliance, forensic certification or a representative corpus.
The manuscript's retained n=10 corpus is produced by experiments.image_factory
and its native population path, not by this helper.
"""

import datetime
import hashlib
import json
import platform
import random
import subprocess
from pathlib import Path

from ..crypto.engine import encrypt
from ..parser.image import F2FSImage


class DatasetGenerator:
    """
    Generates reproducible synthetic F2FS images with embedded anti-forensic
    artifacts and accompanying ground-truth label files.

    Parameters
    ----------
    output_dir : Path
        Directory where generated images and metadata are written.
    seed : int
        Master Python payload RNG seed; not a standards-compliance assertion.
    size_mb : int
        Image size in megabytes. Must be ≥ 40 for a valid F2FS.
    """

    DATASET_SCHEMA_VERSION = "2.0"
    POPULATION_DEPENDENT_TECHNIQUES: set[str] = set()

    def __init__(
        self,
        output_dir: Path,
        seed: int = 42,
        size_mb: int = 64,
    ):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        (self.output_dir / "images").mkdir(exist_ok=True)

        self.seed = seed
        self.size_mb = size_mb
        self.rng = random.Random(seed)  # seeded RNG, never os.urandom()

    # ------------------------------------------------------------------
    # Image creation
    # ------------------------------------------------------------------

    def create_blank_image(self, index: int) -> Path:
        """
        Create a blank F2FS image of self.size_mb megabytes.
        Uses dd + mkfs.f2fs when available on Linux; falls back to a
        pre-fabricated minimal binary image for CI/testing environments.
        """
        img_path = self.output_dir / "images" / f"f2af_dataset_{index:03d}.img"

        if platform.system() == "Linux":
            # Create empty image with dd
            subprocess.run(
                ["dd", "if=/dev/zero", f"of={img_path}", "bs=1M", f"count={self.size_mb}"],
                check=True,
                capture_output=True,
            )
            # Format as F2FS
            subprocess.run(["mkfs.f2fs", "-f", str(img_path)], check=True, capture_output=True)
        else:
            # In non-Linux environments, create a minimal test image with
            # correct F2FS magic at the expected superblock offset.
            # This is sufficient for unit tests that mock low-level I/O.
            self._create_mock_image(img_path)

        return img_path

    def _create_mock_image(self, path: Path):
        """Create a minimal mock image with valid F2FS magic for testing."""
        import struct

        data = bytearray(self.size_mb * 1024 * 1024)
        # Write F2FS magic at superblock offset 1024
        struct.pack_into("<I", data, 1024, 0xF2F52010)
        # Write plausible superblock fields
        struct.pack_into("<HH", data, 1024 + 4, 1, 1)  # major/minor
        struct.pack_into("<I", data, 1024 + 8, 9)  # log_sectorsize (512)
        struct.pack_into("<I", data, 1024 + 12, 3)  # log_sectors_per_block
        struct.pack_into("<I", data, 1024 + 16, 12)  # log_blocksize (4096)
        struct.pack_into("<I", data, 1024 + 20, 9)  # log_blocks_per_seg (512)
        struct.pack_into("<I", data, 1024 + 24, 1)  # segs_per_sec
        struct.pack_into("<I", data, 1024 + 28, 1)  # secs_per_zone
        path.write_bytes(bytes(data))

    # ------------------------------------------------------------------
    # Ground-truth artifact injection
    # ------------------------------------------------------------------

    def inject_artifact(
        self,
        image: F2FSImage,
        technique_class,
        payload_len: int,
        passphrase: str,
    ) -> dict:
        """
        Inject a single anti-forensic artifact into the image and return
        a ground-truth label dict.
        """
        payload = bytes(self.rng.getrandbits(8) for _ in range(payload_len))
        payload_hash = hashlib.sha256(payload).hexdigest()

        encrypted = encrypt(payload, passphrase)
        technique = technique_class(image, seed=self.seed)
        technique.write(encrypted)

        return {
            "technique": technique_class.__name__,
            "region": technique.region,
            "payload_sha256": payload_hash,
            "payload_len": payload_len,
            "passphrase": "REDACTED",  # never stored in plaintext
            "requires_population": (
                technique_class.__name__ in self.POPULATION_DEPENDENT_TECHNIQUES
            ),
            "skip_reason": None,
            "written_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    # ------------------------------------------------------------------
    # Full dataset generation
    # ------------------------------------------------------------------

    def generate(
        self,
        technique_classes: list,
        n_images: int = 5,
        payload_len: int = 64,
        passphrase: str = "f2af_research_2025",
    ) -> list[dict]:
        """
        Generate n_images F2FS images, each containing one artifact per
        technique, and write ground-truth labels to dataset_labels.json.

        Returns
        -------
        list[dict]
            List of dataset entry records (one per image).
        """
        dataset = []

        for i in range(n_images):
            img_path = self.create_blank_image(i)

            with F2FSImage(img_path, writable=True, seed=self.seed) as image:
                artifacts = []
                for tc in technique_classes:
                    try:
                        record = self.inject_artifact(image, tc, payload_len, passphrase)
                        artifacts.append(record)
                    except (ValueError, OSError, subprocess.SubprocessError) as exc:
                        requires_population = tc.__name__ in self.POPULATION_DEPENDENT_TECHNIQUES
                        artifacts.append(
                            {
                                "technique": tc.__name__,
                                "requires_population": requires_population,
                                "skip_reason": (
                                    "requires_populated_filesystem"
                                    if requires_population else "write_failed"
                                ),
                                "error": str(exc),
                            }
                        )

                entry = {
                    "schema_version": self.DATASET_SCHEMA_VERSION,
                    "phase": "phase2_tifs_benchmark",
                    "image_file": str(img_path.relative_to(self.output_dir)),
                    "sha256": image.sha256,
                    "seed": self.seed,
                    "size_mb": self.size_mb,
                    "platform": platform.platform(),
                    "python": platform.python_version(),
                    "technique_count": len(technique_classes),
                    "techniques": [tc.__name__ for tc in technique_classes],
                    "population_dependent_techniques": sorted(
                        self.POPULATION_DEPENDENT_TECHNIQUES
                    ),
                    "artifact_count": len(artifacts),
                    "skipped_count": sum(1 for a in artifacts if a.get("skip_reason")),
                    "artifacts": artifacts,
                }
            dataset.append(entry)

        # Write labels file
        labels_path = self.output_dir / "dataset_labels.json"
        with open(labels_path, "w") as fh:
            json.dump(dataset, fh, indent=2)

        return dataset
