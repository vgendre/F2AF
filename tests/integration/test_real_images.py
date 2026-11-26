"""
tests/integration/test_real_images.py
=======================================
Integration tests using real mkfs.f2fs images.

REQUIREMENTS:
  sudo apt-get install f2fs-tools sleuthkit
  sudo pytest tests/integration/ -m integration -v

These tests are skipped automatically on non-Linux or without root.
They validate the same hide/reveal/clear cycle as unit tests but on
authentic F2FS structures produced by the real kernel filesystem driver.
"""

import os
import platform

import pytest

IS_LINUX = platform.system() == "Linux"
IS_ROOT = os.geteuid() == 0 if IS_LINUX else False

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not IS_LINUX, reason="Linux only")
@pytest.mark.skipif(not IS_ROOT, reason="Requires root")
class TestRealImageTechniques:
    """End-to-end hide/reveal/clear on real mkfs.f2fs images."""

    @pytest.mark.parametrize(
        "TClass",
        [
            pytest.param("NATManipulation", id="nat"),
            pytest.param("CheckpointAbuse", id="checkpoint"),
            pytest.param("SITSlack", id="sit"),
            pytest.param("OrphanInodeMisuse", id="orphan"),
            pytest.param("NodePageSlack", id="nodesl"),
            pytest.param("SegmentHiding", id="segment"),
        ],
    )
    def test_hide_reveal_clear(self, real_writable_image, TClass):
        """
        Verify write/read/clear roundtrip on real F2FS structure.
        This is the critical test that unit tests (mock images) cannot provide.
        """
        from f2af.crypto.engine import decrypt, encrypt
        from f2af.techniques import ALL_TECHNIQUES

        TechClass = next(t for t in ALL_TECHNIQUES if t.__name__ == TClass)
        plaintext = b"real_image_integration_test_2025"
        passphrase = "f2af_integration_real_pw"
        ciphertext = encrypt(plaintext, passphrase)

        t = TechClass(real_writable_image)
        cap = t.capacity()

        if len(ciphertext) > cap:
            pytest.skip(f"{TClass} capacity ({cap}B) < payload ({len(ciphertext)}B)")

        t.write(ciphertext)
        recovered = t.read()
        assert recovered == ciphertext, "Recovered ciphertext must match written"
        assert decrypt(recovered, passphrase) == plaintext, "Decrypted payload must match"

        t.clear()
        after_clear = t.read()
        assert after_clear == b"", "After clear(), read() must return empty"

    def test_capacity_positive_on_real_image(self, real_writable_image):
        """All six techniques must report positive capacity on a real F2FS image."""
        from f2af.techniques import ALL_TECHNIQUES

        for TClass in ALL_TECHNIQUES:
            t = TClass(real_writable_image)
            cap = t.capacity()
            assert cap > 0, f"{TClass.__name__} capacity is 0 on real image"

    def test_image_sha256_recorded(self, real_writable_image):
        """SHA-256 must be recorded for ISO/IEC 27037 provenance."""
        assert len(real_writable_image.sha256) == 64
        assert real_writable_image.sha256.isalnum()


@pytest.mark.skipif(not IS_LINUX, reason="Linux only")
class TestFsckSurvival:
    """Payload survival after fsck.f2fs."""

    @pytest.mark.skipif(not IS_ROOT, reason="Requires root")
    def test_nat_survives_fsck(self, real_writable_image, tmp_path):
        """NAT Manipulation payload must survive fsck.f2fs -f."""
        from experiments.image_factory import fsck_image
        from f2af.crypto.engine import encrypt
        from f2af.parser.image import F2FSImage
        from f2af.techniques.nat_manipulation import NATManipulation

        payload = encrypt(b"fsck_survival_test_payload", "fsck_pw")
        t = NATManipulation(real_writable_image)

        if len(payload) > t.capacity():
            pytest.skip("Payload exceeds capacity")

        t.write(payload)
        img_path = real_writable_image.path
        real_writable_image.close()

        success, output = fsck_image(img_path, repair=True)

        with F2FSImage(img_path, writable=False) as img2:
            t2 = NATManipulation(img2)
            recovered = t2.read()

        assert recovered == payload, (
            f"NAT payload did not survive fsck. fsck output: {output[:200]}"
        )


@pytest.mark.skipif(not IS_LINUX, reason="Linux only")
@pytest.mark.skipif(not IS_ROOT, reason="Requires root")
class TestMountUmount:
    """Payload survival after mount/umount cycle."""

    def test_nat_survives_mount_umount(self, real_writable_image, tmp_path):
        """NAT payload must survive a full mount/umount cycle."""
        from experiments.image_factory import mount_image, umount_image
        from f2af.crypto.engine import encrypt
        from f2af.parser.image import F2FSImage
        from f2af.techniques.nat_manipulation import NATManipulation

        payload = encrypt(b"mount_umount_survival_test", "mount_pw")
        t = NATManipulation(real_writable_image)

        if len(payload) > t.capacity():
            pytest.skip("Payload exceeds capacity")

        t.write(payload)
        img_path = real_writable_image.path
        real_writable_image.close()

        mnt = tmp_path / "mnt"
        mnt.mkdir()

        try:
            loop_dev = mount_image(img_path, mnt)
            # Create a test file to exercise the filesystem
            (mnt / "test.txt").write_text("mount test")
            umount_image(loop_dev, mnt)
        except Exception as e:
            pytest.skip(f"Mount failed: {e}")

        with F2FSImage(img_path, writable=False) as img2:
            t2 = NATManipulation(img2)
            recovered = t2.read()

        assert recovered == payload, "NAT payload must survive mount/umount"
