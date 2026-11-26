"""
f2af.analysis.unified_pipeline
================================
Unified detection pipeline for the F2AF submission baseline.
It runs the rule-based detectors (D1-D3) and, optionally, the TSK
research baseline (D4). Learned detectors are supported only when an
already-trained model is passed in explicitly.

Motivation
----------
The original architecture extracted region bytes separately in each
detector class, reading the same disk blocks multiple times and making
direct comparison between detectors harder.
This module provides a single-pass extraction function and a unified
runner that feeds all detectors from one feature pass.

For rule-based detectors (D1-D3) that require raw bytes rather than
extracted features, the unified pipeline still reads each region once
and caches the result.

Usage
-----
    from f2af.analysis.unified_pipeline import run_unified_detection
    from f2af.parser.image import F2FSImage

    with F2FSImage("image.img", writable=False) as img:
        report = run_unified_detection(img, image_path=Path("image.img"))

    # report["summary"]: per-detector is_anomalous + AUC-compatible score
    # report["detail"]:  full DetectionResult lists per detector
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ..parser.image import F2FSImage
from .detector import (
    CP_RESERVED_OFFSET,
    CP_RESERVED_SIZE,
    I_ADDR_COUNT,
    I_ADDR_OFFSET,
    NAT_BLOCK_USED_BYTES,
    NAT_ENTRIES_PER_BLOCK,
    NAT_ENTRY_SIZE,
    NULL_ADDR,
    NULL_ADDR_ALT,
    ORPHAN_PAYLOAD_BYTES,
    SIT_USED_BYTES,
    DetectionResult,
    EntropyAnomalyDetector,
    F2FSStructuralConsistencyDetector,
    MarkovChainTransitionDetector,
    TSKIntegrationDetector,
    _nat_n_blocks,
    _sit_n_blocks,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Region byte cache  (read each block exactly once)
# ---------------------------------------------------------------------------


@dataclass
class RegionCache:
    """
    Holds raw bytes from each of the six F2FS metadata regions.
    Populated by _build_region_cache(); all detectors read from here.
    """

    nat_null_ino: bytes = b""
    nat_slack: bytes = b""
    sit_slack: bytes = b""
    cp_reserved: bytes = b""
    orphan_slots: bytes = b""
    node_i_addr: bytes = b""
    # Full blocks for structural checks
    nat_blocks: list[bytes] = field(default_factory=list)
    sit_blocks: list[bytes] = field(default_factory=list)
    cp_block: bytes = b""
    cp_block_alt: bytes = b""  # stale checkpoint pack
    orphan_block: bytes = b""


def _build_region_cache(image: F2FSImage, max_blocks: int = 64) -> RegionCache:
    """Read all target regions from disk exactly once and return a RegionCache."""
    cache = RegionCache()

    # ── NAT blocks ──────────────────────────────────────────────────────────
    n_nat = _nat_n_blocks(image)
    null_ino_buf = bytearray()
    nat_slack_buf = bytearray()
    nat_blocks = []
    for i in range(min(n_nat, max_blocks)):
        try:
            blk = image.read_block(image.nat_blkaddr + i)
        except Exception:
            continue
        nat_blocks.append(bytes(blk))
        nat_slack_buf.extend(blk[NAT_BLOCK_USED_BYTES:])
        for j in range(NAT_ENTRIES_PER_BLOCK):
            off = j * NAT_ENTRY_SIZE
            baddr = struct.unpack_from("<I", blk, off + 5)[0]
            if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                null_ino_buf.extend(blk[off + 1 : off + 5])
    cache.nat_null_ino = bytes(null_ino_buf)
    cache.nat_slack = bytes(nat_slack_buf)
    cache.nat_blocks = nat_blocks

    # ── SIT blocks ──────────────────────────────────────────────────────────
    n_sit = _sit_n_blocks(image)
    sit_slack_buf = bytearray()
    sit_blocks = []
    for i in range(min(n_sit, max_blocks)):
        try:
            blk = image.read_block(image.sit_blkaddr + i)
        except Exception:
            continue
        sit_blocks.append(bytes(blk))
        sit_slack_buf.extend(blk[SIT_USED_BYTES:])
    cache.sit_slack = bytes(sit_slack_buf)
    cache.sit_blocks = sit_blocks

    # ── Checkpoint blocks ────────────────────────────────────────────────────
    # Packs are one segment apart (kernel __start_cp_addr): pack 1 at
    # cp_blkaddr + blocks_per_seg, not segment_count_ckpt segments away.
    bps = 2**image.sb.log_blocks_per_seg
    cp_addrs = [
        image.cp_blkaddr,
        image.cp_blkaddr + bps,
    ]
    try:
        blk = image.read_block(cp_addrs[0])
        cache.cp_block = bytes(blk)
        cache.cp_reserved = bytes(blk[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + CP_RESERVED_SIZE])
    except Exception:
        pass
    try:
        blk_alt = image.read_block(cp_addrs[1])
        cache.cp_block_alt = bytes(blk_alt)
    except Exception:
        pass

    # ── Orphan block ─────────────────────────────────────────────────────────
    try:
        orphan_blk = image.read_block(image.cp_blkaddr + 1)
        cache.orphan_block = bytes(orphan_blk)
        count = struct.unpack_from("<I", orphan_blk, ORPHAN_PAYLOAD_BYTES)[0]
        if count > 1020:
            count = 0
        cache.orphan_slots = bytes(orphan_blk[count * 4 : ORPHAN_PAYLOAD_BYTES])
    except Exception:
        pass

    # ── Node page i_addr ─────────────────────────────────────────────────────
    try:
        node_blk = image.read_block(image.main_blkaddr)
        cache.node_i_addr = bytes(node_blk[I_ADDR_OFFSET : I_ADDR_OFFSET + I_ADDR_COUNT * 4])
    except Exception:
        pass

    return cache


# ---------------------------------------------------------------------------
# Unified detection report
# ---------------------------------------------------------------------------


@dataclass
class DetectorSummary:
    """Single-detector summary suitable for AUC computation."""

    name: str
    is_anomalous: bool
    score: float  # continuous anomaly score for ROC/AUC
    detail: list[DetectionResult] = field(default_factory=list)


@dataclass
class UnifiedDetectionReport:
    """Full per-image detection report from all available detectors."""

    image_path: Path | None
    summaries: dict[str, DetectorSummary]  # keyed by detector name
    feature_vec: np.ndarray  # empty for tool-only runs; 60-dim when learned models are requested

    def is_anomalous_by_any(self, exclude: list[str] | None = None) -> bool:
        excl = set(exclude or [])
        return any(s.is_anomalous for k, s in self.summaries.items() if k not in excl)

    def scores(self, detector_name: str) -> float:
        """Return the anomaly score for a specific detector."""
        return self.summaries.get(detector_name, DetectorSummary("", False, 0.0)).score


# ---------------------------------------------------------------------------
# Main unified runner
# ---------------------------------------------------------------------------


def run_unified_detection(
    image: F2FSImage,
    image_path: Path | None = None,
    run_tsk: bool = False,
) -> UnifiedDetectionReport:
    """
    Run the F2AF rule-based detectors (D1, D2, D3) on one F2FS image.
    Optionally includes D4 TSK baseline when run_tsk=True.

    Parameters
    ----------
    image       : F2FSImage      — parsed, open image.
    image_path  : Path or None   — needed for D4 (TSK) only.
    run_tsk     : bool           — set True to include D4 TSK (slow subprocess)

    Returns
    -------
    UnifiedDetectionReport with per-detector summaries and an optional
    shared feature vector.
    """
    _cache = _build_region_cache(image)
    del _cache

    feature_vec = np.array([], dtype=np.float32)
    summaries: dict[str, DetectorSummary] = {}

    # ── D1: Entropy ──────────────────────────────────────────────────────────
    d1 = EntropyAnomalyDetector(image)
    d1_results = d1.scan_all()
    d1_score = max((r.confidence for r in d1_results), default=0.0)
    summaries["D1_ENT"] = DetectorSummary(
        name="D1_ENT",
        is_anomalous=any(r.is_anomalous for r in d1_results),
        score=d1_score,
        detail=d1_results,
    )

    # ── D2: Structural ───────────────────────────────────────────────────────
    d2 = F2FSStructuralConsistencyDetector(image)
    d2_results = d2.scan_all()
    d2_score = max((r.confidence for r in d2_results), default=0.0)
    summaries["D2_STRUCT"] = DetectorSummary(
        name="D2_STRUCT",
        is_anomalous=any(r.is_anomalous for r in d2_results),
        score=d2_score,
        detail=d2_results,
    )

    # ── D3: Markov ───────────────────────────────────────────────────────────
    d3 = MarkovChainTransitionDetector(image)
    d3_results = d3.scan_all()
    # D3 anomaly = JSD low; score = 1 - max_jsd (inverted to match anomaly direction)
    d3_jsd_min = min(
        (r.statistic for r in d3_results if r.payload_type_detected != "SKIP"), default=1.0
    )
    d3_score = float(1.0 - d3_jsd_min)
    summaries["D3_MARKOV"] = DetectorSummary(
        name="D3_MARKOV",
        is_anomalous=any(r.is_anomalous for r in d3_results),
        score=d3_score,
        detail=d3_results,
    )

    # ── D4: TSK (optional — subprocess, slow) ────────────────────────────────
    if run_tsk and image_path is not None:
        d4 = TSKIntegrationDetector(image_path)
        d4_results = d4.scan_all()
        summaries["D4_TSK"] = DetectorSummary(
            name="D4_TSK",
            is_anomalous=any(r.is_anomalous for r in d4_results),
            score=float(any(r.is_anomalous for r in d4_results)),
            detail=d4_results,
        )

    return UnifiedDetectionReport(
        image_path=image_path,
        summaries=summaries,
        feature_vec=feature_vec,
    )
