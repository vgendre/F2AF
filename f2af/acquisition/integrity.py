"""
f2af.acquisition.integrity
==========================
Host-side image integrity verification for acquired F2FS evidence images.

This module is intentionally read-only.  It computes a local SHA-256 digest
and, when available, compares it with an expected digest and/or an acquisition
chain-of-custody JSON file produced by ``f2af acquire``.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from f2af import __version__

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class IntegrityResult:
    image_path: str
    size_bytes: int
    sha256: str
    expected_sha256: str | None
    coc_path: str | None
    coc_sha256_host: str | None
    coc_sha256_device: str | None
    matches_expected: bool | None
    matches_coc_host: bool | None
    matches_coc_device: bool | None
    integrity_ok: bool
    checked_at_utc: str
    f2af_version: str
    python_version: str
    platform: str
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the SHA-256 hex digest of ``path`` using streaming reads."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def load_coc(path: str | Path) -> dict:
    """Load a chain-of-custody JSON document."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Chain-of-custody file must contain a JSON object.")
    return data


def _normalise_digest(value: str | None) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value.lower() if _SHA256_RE.fullmatch(value) else value


def verify_image_integrity(
    image_path: str | Path,
    *,
    expected_sha256: str | None = None,
    coc_path: str | Path | None = None,
) -> IntegrityResult:
    """
    Verify a local image against an expected SHA-256 and/or acquisition CoC.

    If neither ``expected_sha256`` nor ``coc_path`` is supplied, this returns a
    successful hash-only report.  If comparison material is supplied, every
    supplied digest must match the local image digest.
    """
    image = Path(image_path)
    digest = sha256_file(image)
    expected = _normalise_digest(expected_sha256)
    notes: list[str] = []
    checks: list[bool] = []

    matches_expected: bool | None = None
    if expected is not None:
        if not _SHA256_RE.fullmatch(expected):
            matches_expected = False
            notes.append("Expected SHA-256 is not a valid 64-character hex digest.")
        else:
            matches_expected = digest == expected.lower()
            notes.append(
                "Expected SHA-256 matched local image."
                if matches_expected
                else "Expected SHA-256 did not match local image."
            )
        checks.append(bool(matches_expected))

    coc_host: str | None = None
    coc_device: str | None = None
    matches_coc_host: bool | None = None
    matches_coc_device: bool | None = None
    coc_str = str(coc_path) if coc_path is not None else None

    if coc_path is not None:
        try:
            coc = load_coc(coc_path)
            coc_host = _normalise_digest(coc.get("sha256_host"))
            coc_device = _normalise_digest(coc.get("sha256_device"))
            if coc_host:
                matches_coc_host = digest == coc_host.lower()
                notes.append(
                    "CoC host SHA-256 matched local image."
                    if matches_coc_host
                    else "CoC host SHA-256 did not match local image."
                )
                checks.append(matches_coc_host)
            else:
                matches_coc_host = False
                notes.append("CoC file does not contain sha256_host.")
                checks.append(False)

            if coc_device:
                if _SHA256_RE.fullmatch(coc_device):
                    matches_coc_device = digest == coc_device.lower()
                    notes.append(
                        "CoC device SHA-256 matched local image."
                        if matches_coc_device
                        else "CoC device SHA-256 did not match local image."
                    )
                    checks.append(matches_coc_device)
                else:
                    matches_coc_device = False
                    notes.append("CoC sha256_device is not a valid SHA-256 digest.")
                    checks.append(False)
            else:
                notes.append("CoC device SHA-256 not available; host hash was used.")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            matches_coc_host = False
            matches_coc_device = False
            notes.append(f"Could not read valid CoC JSON: {exc}")
            checks.append(False)

    if not checks:
        notes.append("No expected hash or CoC supplied; local SHA-256 report only.")

    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return IntegrityResult(
        image_path=str(image.resolve()),
        size_bytes=image.stat().st_size,
        sha256=digest,
        expected_sha256=expected,
        coc_path=coc_str,
        coc_sha256_host=coc_host,
        coc_sha256_device=coc_device,
        matches_expected=matches_expected,
        matches_coc_host=matches_coc_host,
        matches_coc_device=matches_coc_device,
        integrity_ok=all(checks) if checks else True,
        checked_at_utc=checked_at,
        f2af_version=__version__,
        python_version=platform.python_version(),
        platform=platform.platform(),
        notes=notes,
    )


__all__ = [
    "IntegrityResult",
    "load_coc",
    "sha256_file",
    "verify_image_integrity",
]
