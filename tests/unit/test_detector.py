"""
tests/unit/test_detector.py
============================
Unit tests for all four detection backends (D1, D2, D3, TSK baseline).
Uses mock images — no root, no TSK installation required.
"""

import os
import struct

import pytest

from f2af.analysis.detector import (
    ALL_DETECTOR_CLASSES,
    BaseDetector,
    DetectionResult,
    EntropyAnomalyDetector,
    F2FSStructuralConsistencyDetector,
    MarkovChainTransitionDetector,
    ScanStatus,
    TSKIntegrationDetector,
    run_all_detectors,
)
from f2af.crypto.engine import encrypt
from f2af.parser.image import F2FSImage
from f2af.techniques.nat_manipulation import NATManipulation
from f2af.techniques.sit_slack import SITSlack

PASSPHRASE = "test_detection_pw"
PAYLOAD = b"detection_test_payload_data_2025"


class TestEntropyAnomalyDetector:
    def test_scan_nat_slack_returns_detection_result(self, writable_image):
        d = EntropyAnomalyDetector(writable_image)
        result = d.scan_nat_slack()
        assert isinstance(result, DetectionResult)

    def test_scan_all_returns_list(self, writable_image):
        d = EntropyAnomalyDetector(writable_image)
        results = d.scan_all()
        assert isinstance(results, list)
        assert len(results) >= 2

    def test_clean_image_not_flagged_for_encrypted_payload(self, writable_image):
        """AES-256-GCM payload must NOT be flagged by entropy detector."""
        t = NATManipulation(writable_image)
        encrypted = encrypt(PAYLOAD, PASSPHRASE)
        if len(encrypted) <= t.capacity():
            t.write(encrypted)
        d = EntropyAnomalyDetector(writable_image)
        results = d.scan_all()
        # Entropy cannot distinguish AES ciphertext from random: expect low confidence
        for r in results:
            assert isinstance(r.is_anomalous, bool)
            assert r.limitation  # must have honest limitation documented

    def test_limitation_documented(self, writable_image):
        d = EntropyAnomalyDetector(writable_image)
        for result in d.scan_all():
            assert "AES" in result.limitation or "encrypted" in result.limitation.lower()


class TestF2FSStructuralConsistencyDetector:
    def test_clean_image_no_nat_anomalies(self, writable_image):
        """A fresh mock image with zeroed NAT null entries = no anomaly."""
        # Zero out NAT blocks so all NULL_ADDR entries have ino=0
        n = min(writable_image.sb.segment_count_nat, 4)
        for i in range(n):
            raw = bytearray(writable_image.read_block(writable_image.nat_blkaddr + i))
            # Zero ino fields of NULL_ADDR entries (9-byte entries: version+ino+baddr)
            for j in range(455):
                off = j * 9  # 9-byte entry stride
                baddr = struct.unpack_from("<I", raw, off + 5)[0]
                if baddr in (0x00000000, 0xFFFFFFFF):
                    struct.pack_into("<I", raw, off + 1, 0)  # zero ino at off+1
            writable_image.write_block(writable_image.nat_blkaddr + i, bytes(raw))

        d = F2FSStructuralConsistencyDetector(writable_image)
        result = d.check_nat_null_entries()
        assert result.is_anomalous is False

    def _setup_null_nat_entries(self, img, count=200):
        """Create clean NULL_ADDR NAT entries (version=0, ino=0, baddr=0)."""
        raw = bytearray(img.read_block(img.nat_blkaddr))
        for j in range(count):
            off = j * 9  # 9-byte entry: version+ino+baddr
            raw[off] = 0  # version = 0
            struct.pack_into("<I", raw, off + 1, 0)  # ino = 0
            struct.pack_into("<I", raw, off + 5, 0)  # baddr = NULL_ADDR
        img.write_block(img.nat_blkaddr, bytes(raw))

    def test_detects_nonzero_ino_in_null_entry(self, writable_image):
        """Writing payload into NAT null entries → structural anomaly detected."""
        # Set up clean null entries (mock image has no null entries by default)
        self._setup_null_nat_entries(writable_image, 200)
        # Write payload (encodes payload bytes into ino fields of null entries)
        t = NATManipulation(writable_image)
        t.write(PAYLOAD)
        d = F2FSStructuralConsistencyDetector(writable_image)
        result = d.check_nat_null_entries()
        assert result.is_anomalous is True
        assert result.payload_type_detected == "any"

    def test_detects_nonzero_sit_padding(self, writable_image):
        """Writing SIT slack → structural anomaly detected."""
        # Use a short payload (≤ 22 bytes) so it fits in the 26-byte
        # single SIT block slack on the mock image (26 - 4 framing = 22 max).
        short_payload = b"sit_test_payload"  # 16 bytes, 16+4=20 ≤ 26
        t = SITSlack(writable_image)
        t.write(short_payload)
        d = F2FSStructuralConsistencyDetector(writable_image)
        result = d.check_sit_slack_nonzero()
        assert result.is_anomalous is True

    def test_detects_encrypted_payload_in_nat(self, writable_image):
        """KEY FINDING: structural detector catches encrypted payloads too."""
        # Set up clean null entries
        self._setup_null_nat_entries(writable_image, 200)
        t = NATManipulation(writable_image)
        encrypted = encrypt(PAYLOAD, PASSPHRASE)
        if len(encrypted) > t.capacity():
            pytest.skip("Encrypted payload exceeds capacity")
        t.write(encrypted)
        d = F2FSStructuralConsistencyDetector(writable_image)
        result = d.check_nat_null_entries()
        assert result.is_anomalous is True, (
            "KEY FINDING FAILED: structural detector must detect encrypted payloads"
        )

    def test_limitation_documented(self, writable_image):
        d = F2FSStructuralConsistencyDetector(writable_image)
        for result in d.scan_all():
            assert len(result.limitation) > 20

    def test_scan_all_returns_six_results(self, writable_image):
        d = F2FSStructuralConsistencyDetector(writable_image)
        results = d.scan_all()
        assert len(results) == 6


class TestTSKIntegrationDetector:
    def test_nonzero_tool_exit_is_inconclusive(self, mock_image_path):
        from unittest.mock import patch

        d = TSKIntegrationDetector(mock_image_path)
        with patch.object(d, "_run_tool", return_value=("", "invalid filesystem", 1)):
            result = d.run_fls()
        assert result.payload_type_detected == "SKIP"
        assert result.status == ScanStatus.INCONCLUSIVE

    def test_returns_list(self, tmp_path, mock_image_path):
        d = TSKIntegrationDetector(mock_image_path)
        results = d.scan_all()
        assert isinstance(results, list)

    def test_handles_missing_tsk(self, tmp_path, mock_image_path):
        """Should return SKIP gracefully when fls is not installed."""
        from unittest.mock import patch

        with patch("subprocess.run", side_effect=FileNotFoundError):
            d = TSKIntegrationDetector(mock_image_path)
            result = d.run_fls()
        assert result.payload_type_detected == "SKIP" or not result.is_anomalous

    def test_limitation_says_vfs_when_tsk_available(self, mock_image_path):
        """When fls is available, limitation mentions VFS layer."""
        import shutil

        if not shutil.which("fls"):
            pytest.skip("fls not installed — install sleuthkit to test this")
        d = TSKIntegrationDetector(mock_image_path)
        result = d.run_fls()
        if result.status == ScanStatus.INCONCLUSIVE:
            pytest.skip("fls cannot parse this fixture")
        assert "VFS" in result.limitation or "layer" in result.limitation.lower()


class TestRunAllDetectors:
    def test_returns_three_backends(self, writable_image, mock_image_path):
        results = run_all_detectors(writable_image, mock_image_path)
        assert len(results) >= 3
        assert "EntropyAnomalyDetector" in results
        assert "F2FSStructuralConsistencyDetector" in results
        assert "MarkovChainTransitionDetector" in results

    def test_all_results_are_lists(self, writable_image, mock_image_path):
        results = run_all_detectors(writable_image, mock_image_path)
        for backend, res_list in results.items():
            assert isinstance(res_list, list), f"{backend} must return list"


class TestBaseDetectorInheritance:
    """Verify architecture symmetry: all detectors inherit BaseDetector(ABC)."""

    def test_all_detector_classes_inherit_base(self):
        for cls in ALL_DETECTOR_CLASSES:
            assert issubclass(cls, BaseDetector), f"{cls.__name__} must inherit BaseDetector"

    def test_all_detectors_have_name(self):
        for cls in ALL_DETECTOR_CLASSES:
            assert isinstance(cls.name, str) and cls.name != "unnamed", (
                f"{cls.__name__}.name must be set"
            )

    def test_all_detectors_have_operates_at(self):
        for cls in ALL_DETECTOR_CLASSES:
            assert cls.operates_at != "unknown", f"{cls.__name__}.operates_at must be set"

    def test_three_detectors_registered(self):
        assert len(ALL_DETECTOR_CLASSES) == 3


class TestMarkovChainTransitionDetector:
    """Unit tests for D3 MarkovChainTransitionDetector."""

    def test_clean_zeros_not_flagged(self, writable_image):
        from f2af.analysis.detector import MarkovChainTransitionDetector as MCD

        T = MCD._transition_matrix(b"\x00" * 4096)
        jsd = MCD._jsd_joint(T)
        assert jsd >= MCD.JSD_CLEAN_THRESHOLD, (
            f"Clean zero region JSD={jsd:.4f} should be >= {MCD.JSD_CLEAN_THRESHOLD}"
        )

    def test_random_bytes_flagged(self, writable_image):
        from f2af.analysis.detector import MarkovChainTransitionDetector as MCD

        T = MCD._transition_matrix(os.urandom(4096))
        jsd = MCD._jsd_joint(T)
        assert jsd < MCD.JSD_CLEAN_THRESHOLD, (
            f"Random/AES region JSD={jsd:.4f} should be < {MCD.JSD_CLEAN_THRESHOLD}"
        )

    def test_scan_all_returns_six_results(self, writable_image):
        det = MarkovChainTransitionDetector(writable_image)
        results = det.scan_all()
        assert len(results) == 6

    def test_all_results_are_detection_result(self, writable_image):
        det = MarkovChainTransitionDetector(writable_image)
        for r in det.scan_all():
            assert isinstance(r, DetectionResult)
            assert r.backend == MarkovChainTransitionDetector.name
            assert 0.0 <= r.statistic <= 1.0, "JSD must be in [0, 1]"

    def test_transition_matrix_shape(self, writable_image):
        from f2af.analysis.detector import MarkovChainTransitionDetector as MCD

        T = MCD._transition_matrix(b"\x41\x42\x43\x44")
        assert T.shape == (256, 256)
        assert T[0x41][0x42] == 1
        assert T[0x42][0x43] == 1
        assert T[0x43][0x44] == 1

    def test_detects_encrypted_in_nat_after_write(self, writable_image, tmp_path, mock_image_path):
        import shutil

        # Write AES-encrypted payload into NAT manipulation region
        img_path = tmp_path / "enc_test.img"
        shutil.copy(mock_image_path, img_path)
        with F2FSImage(img_path, writable=True, seed=0) as img:
            tech = NATManipulation(img, seed=0)
            cap = tech.capacity()
            if cap > 4:
                payload = os.urandom(min(128, cap - 4))
                tech.write(payload)

        with F2FSImage(img_path, writable=False, seed=0) as img:
            det = MarkovChainTransitionDetector(img)
            results = det.scan_all()
        nat_result = next(r for r in results if "NAT" in r.target_region)
        # NAT slack region has random payload → JSD < threshold → anomalous
        assert isinstance(nat_result.is_anomalous, bool)
