"""
tests.unit.test_image_regression
================================
Regression tests for image I/O, thread-safety, determinism, and provenance handling.
"""

import threading
import time
from pathlib import Path

import pytest

from experiments.image_factory import MockImageFactory
from f2af.determinism import current_seed, set_global_seed
from f2af.forensic_validation.experiment_runner import baseline_source
from f2af.parser.image import F2FSImage

# ---------------------------------------------------------------------------
# Lazy SHA-256 computation and cache invalidation
# ---------------------------------------------------------------------------


def test_sha256_is_lazy(tmp_path: Path):
    """Opening an image must not immediately hash the whole file."""
    img_path = MockImageFactory(tmp_path).create(size_mb=16, seed=0, index=0)

    t0 = time.monotonic()
    img = F2FSImage(img_path, writable=False)
    elapsed_open = time.monotonic() - t0

    # Opening should be well under 0.1s even for gigabyte images.  On this
    # 16 MiB test image the whole-file hash would still be < 50 ms, so we
    # instead assert that the cached SHA-256 starts as None.
    assert img._sha256 is None, "SHA-256 should be lazy; not computed at open"

    # Accessing the property must populate the cache.
    digest = img.sha256
    assert isinstance(digest, str) and len(digest) == 64
    assert img._sha256 == digest
    img.close()
    # ~0.1s ceiling on opening a 16 MiB image — generous but catches regressions.
    assert elapsed_open < 0.5, f"F2FSImage.__init__ took {elapsed_open:.3f}s (should be fast)"


def test_sha256_invalidated_after_write(tmp_path: Path):
    """Writing to the image must invalidate the cached SHA-256."""
    img_path = MockImageFactory(tmp_path).create(size_mb=8, seed=0, index=0)

    with F2FSImage(img_path, writable=True) as img:
        digest_before = img.sha256
        assert img._sha256 is not None

        # Write at a safe offset (past the superblock, into a padding region)
        img.write_bytes(0x20000, b"AAAA")

        # SHA-256 must have been invalidated
        assert img._sha256 is None, "SHA-256 cache not invalidated after write_bytes"
        digest_after = img.sha256
        assert digest_after != digest_before


# ---------------------------------------------------------------------------
# Timezone-aware provenance timestamps
# ---------------------------------------------------------------------------


def test_no_deprecation_warning_on_provenance(tmp_path: Path, recwarn):
    """provenance_record() must not emit any DeprecationWarning on Python 3.12+."""
    img_path = MockImageFactory(tmp_path).create(size_mb=8, seed=0, index=0)
    with F2FSImage(img_path) as img:
        record = img.provenance_record()

    deprecations = [w for w in recwarn.list if issubclass(w.category, DeprecationWarning)]
    assert not deprecations, (
        f"Unexpected DeprecationWarning: {[str(w.message) for w in deprecations]}"
    )
    assert record["opened_at"].endswith("Z")


# ---------------------------------------------------------------------------
# Thread-safe serialized reads
# ---------------------------------------------------------------------------


def test_concurrent_reads_are_serialized(tmp_path: Path):
    """Concurrent read_block calls must not produce torn reads."""
    img_path = MockImageFactory(tmp_path).create(size_mb=16, seed=0, index=0)
    errors = []

    def hammer(img: F2FSImage, blkaddr: int, n: int):
        try:
            for _ in range(n):
                block = img.read_block(blkaddr)
                assert len(block) == 4096, "Torn read detected"
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    with F2FSImage(img_path) as img:
        threads = [threading.Thread(target=hammer, args=(img, 0, 100)) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    assert not errors, f"Concurrent reads raised: {errors}"


# ---------------------------------------------------------------------------
# Idempotent close()
# ---------------------------------------------------------------------------


def test_close_is_idempotent(tmp_path: Path):
    """Calling close() twice must not raise."""
    img_path = MockImageFactory(tmp_path).create(size_mb=8, seed=0, index=0)
    img = F2FSImage(img_path)
    img.close()
    img.close()  # must not raise


# ---------------------------------------------------------------------------
# Deterministic global seeding & optional baseline validation
# ---------------------------------------------------------------------------


def test_set_global_seed_is_deterministic():
    """set_global_seed must make random.random() and numpy.random.random() reproducible."""
    import random

    import numpy as np

    set_global_seed(42)
    a1 = random.random()
    a2 = np.random.random()

    set_global_seed(42)
    b1 = random.random()
    b2 = np.random.random()

    assert a1 == b1, "random.random() not deterministic under set_global_seed"
    assert a2 == b2, "np.random.random() not deterministic under set_global_seed"
    assert current_seed() == 42


def test_set_global_seed_rejects_negative():
    """Negative seeds must be rejected loudly."""
    with pytest.raises(ValueError, match="non-negative"):
        set_global_seed(-1)


def test_baseline_source_returns_none_when_default_missing(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("F2AF_BASELINE_ARCHIVE", raising=False)
    assert baseline_source(tmp_path) is None


def test_baseline_source_rejects_missing_explicit_archive(tmp_path: Path):
    with pytest.raises(RuntimeError, match="identity mismatch"):
        baseline_source(tmp_path, tmp_path / "missing.zip")
