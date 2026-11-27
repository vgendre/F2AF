"""
f2af.acquisition.reliability
=============================
Read-only repeatability checks for F2AF tool validation.

The reliability check repeats deterministic observations on the same image and
reports whether hashes, parse fields, capacity estimates, and optional detector
summaries remain stable. It is designed for repeatable read-only tool verification.
"""

from __future__ import annotations

import json
import platform
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from f2af import __version__
from f2af.acquisition.integrity import sha256_file
from f2af.parser.image import F2FSImage
from f2af.techniques.selection import make_technique


@dataclass(frozen=True)
class ReliabilityResult:
    image_path: str
    repetitions: int
    include_audit: bool
    reliable: bool
    checked_at_utc: str
    f2af_version: str
    python_version: str
    platform: str
    stable_hash: bool
    stable_parse: bool
    stable_capacity: bool
    stable_audit: bool | None
    observations: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_summary(img: F2FSImage) -> dict[str, Any]:
    sb = img.sb
    return {
        "magic": f"0x{sb.magic:08X}",
        "block_count": int(sb.block_count),
        "segment_count": int(sb.segment_count),
        "cp_blkaddr": int(sb.cp_blkaddr),
        "sit_blkaddr": int(sb.sit_blkaddr),
        "nat_blkaddr": int(sb.nat_blkaddr),
        "ssa_blkaddr": int(sb.ssa_blkaddr),
        "main_blkaddr": int(sb.main_blkaddr),
        "root_ino": int(sb.root_ino),
    }


def _capacity_summary(img: F2FSImage, seed: int) -> dict[str, Any]:
    from f2af.techniques.registry import get_registry

    out: dict[str, Any] = {}
    for key, cls in get_registry().items():
        try:
            out[key] = {
                "name": cls.name,
                "region": cls.region,
                "bytes": int(make_technique(img, cls, seed=seed).capacity()),
            }
        except Exception as exc:  # noqa: BLE001 - reliability reports errors as observations
            out[key] = {
                "name": getattr(cls, "name", cls.__name__),
                "region": getattr(cls, "region", "unknown"),
                "bytes": 0,
                "error": str(exc),
            }
    return out


def _audit_summary(img: F2FSImage) -> list[dict[str, Any]]:
    from f2af.analysis.detector import (
        EntropyAnomalyDetector,
        F2FSStructuralConsistencyDetector,
        MarkovChainTransitionDetector,
    )

    rows = []
    for detector_cls in (
        EntropyAnomalyDetector,
        F2FSStructuralConsistencyDetector,
        MarkovChainTransitionDetector,
    ):
        try:
            results = detector_cls(img).scan_all()
        except Exception as exc:  # noqa: BLE001
            rows.append({
                "backend": detector_cls.__name__,
                "target_region": "all",
                "is_anomalous": False,
                "confidence": 0.0,
                "error": str(exc),
            })
            continue
        for result in results:
            rows.append({
                "backend": str(result.backend),
                "target_region": str(result.target_region),
                "is_anomalous": bool(result.is_anomalous),
                "confidence": float(result.confidence),
                "evidence": str(result.evidence or ""),
            })
    rows.sort(key=lambda r: (r["backend"], r["target_region"], r.get("evidence", "")))
    return rows


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def run_reliability_check(
    image_path: str | Path,
    *,
    repetitions: int = 3,
    seed: int = 0,
    include_audit: bool = True,
) -> ReliabilityResult:
    """Repeat read-only observations and report whether they are stable."""
    if repetitions < 2:
        raise ValueError("repetitions must be at least 2")

    image = Path(image_path)
    observations: list[dict[str, Any]] = []
    for idx in range(repetitions):
        with F2FSImage(image, writable=False, seed=seed) as img:
            obs = {
                "run": idx + 1,
                "sha256": sha256_file(image),
                "parse": _parse_summary(img),
                "capacity": _capacity_summary(img, seed),
            }
            if include_audit:
                obs["audit"] = _audit_summary(img)
            observations.append(obs)

    first = observations[0]
    stable_hash = all(o["sha256"] == first["sha256"] for o in observations)
    stable_parse = all(_canonical(o["parse"]) == _canonical(first["parse"]) for o in observations)
    stable_capacity = all(
        _canonical(o["capacity"]) == _canonical(first["capacity"]) for o in observations
    )
    stable_audit = None
    if include_audit:
        stable_audit = all(_canonical(o["audit"]) == _canonical(first["audit"]) for o in observations)

    notes: list[str] = []
    if stable_hash:
        notes.append("Image SHA-256 was stable across repetitions.")
    if stable_parse:
        notes.append("F2FS parse fields were stable across repetitions.")
    if stable_capacity:
        notes.append("Technique capacity estimates were stable across repetitions.")
    if include_audit and stable_audit:
        notes.append("Detector summaries were stable across repetitions.")

    reliability_flags = [stable_hash, stable_parse, stable_capacity]
    if stable_audit is not None:
        reliability_flags.append(stable_audit)
    reliable = all(reliability_flags)
    if not reliable:
        notes.append("At least one repeated observation changed; inspect observations.")

    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return ReliabilityResult(
        image_path=str(image.resolve()),
        repetitions=repetitions,
        include_audit=include_audit,
        reliable=reliable,
        checked_at_utc=checked_at,
        f2af_version=__version__,
        python_version=platform.python_version(),
        platform=platform.platform(),
        stable_hash=stable_hash,
        stable_parse=stable_parse,
        stable_capacity=stable_capacity,
        stable_audit=stable_audit,
        observations=observations,
        notes=notes,
    )


__all__ = ["ReliabilityResult", "run_reliability_check"]
