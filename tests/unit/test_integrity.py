"""Unit tests for host-side image integrity verification."""

import hashlib
import json

from f2af.acquisition.integrity import sha256_file, verify_image_integrity


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_sha256_file_known_bytes(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"f2af-image")

    assert sha256_file(p) == _digest(b"f2af-image")


def test_verify_without_expected_is_report_only_pass(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")

    result = verify_image_integrity(p)

    assert result.integrity_ok is True
    assert result.expected_sha256 is None
    assert "report only" in " ".join(result.notes)


def test_verify_expected_hash_match(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")

    result = verify_image_integrity(p, expected_sha256=_digest(b"image"))

    assert result.integrity_ok is True
    assert result.matches_expected is True


def test_verify_expected_hash_mismatch(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")

    result = verify_image_integrity(p, expected_sha256="0" * 64)

    assert result.integrity_ok is False
    assert result.matches_expected is False


def test_verify_coc_host_and_device_match(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")
    digest = _digest(b"image")
    coc = tmp_path / "image.coc.json"
    coc.write_text(json.dumps({
        "sha256_host": digest,
        "sha256_device": digest,
        "integrity_ok": True,
    }), encoding="utf-8")

    result = verify_image_integrity(p, coc_path=coc)

    assert result.integrity_ok is True
    assert result.matches_coc_host is True
    assert result.matches_coc_device is True


def test_verify_coc_mismatch_fails(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")
    coc = tmp_path / "image.coc.json"
    coc.write_text(json.dumps({"sha256_host": "1" * 64}), encoding="utf-8")

    result = verify_image_integrity(p, coc_path=coc)

    assert result.integrity_ok is False
    assert result.matches_coc_host is False


def test_verify_malformed_coc_fails(tmp_path):
    p = tmp_path / "image.img"
    p.write_bytes(b"image")
    coc = tmp_path / "bad.coc.json"
    coc.write_text("not json", encoding="utf-8")

    result = verify_image_integrity(p, coc_path=coc)

    assert result.integrity_ok is False
    assert result.matches_coc_host is False
