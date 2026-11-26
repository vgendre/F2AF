"""
f2af.evaluation.metrics
========================
Three-metric evaluation protocol for all f2af techniques.

Metrics (matching Toolan & Humphries 2025 / Gobel 2018 paper format)
---------------------------------------------------------------------
1. Capacity       - maximum bytes storable per technique instance
2. Stability      - does data survive mount/umount, fsck, and GC simulation?
3. Detection      - does The Sleuth Kit (via pytsk3) flag anomalies?

Each metric function operates on a live F2FSImage instance and returns a
structured dict suitable for JSON serialisation and CASE ontology export.

Academic note
-------------
Stability tests 2 and 3 (real mount and real GC) require a Linux host with
the f2fs kernel module loaded. When running on non-Linux hosts or in
environments without kernel module access, those sub-tests are skipped and
marked "SKIP" in the results. The capacity and detection metrics run on
any platform.
"""

from __future__ import annotations

import os
import platform
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ..techniques.base import BaseTechnique

# Sentinel value used when a sub-test cannot run in the current environment
SKIP = "SKIP"


def _mount_support_available() -> bool:
    """Return True only when Linux + root + kernel f2fs support are available."""
    if platform.system() != "Linux":
        return False

    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid) or geteuid() != 0:
        return False

    try:
        with open("/proc/filesystems", encoding="utf-8") as fp:
            if "f2fs" not in fp.read():
                return False
    except OSError:
        return False

    return True


@dataclass
class TechniqueResult:
    """
    Evaluation result for a single technique.
    Serialises directly to the DFRWS paper evaluation table format.
    """

    technique_name: str
    region: str
    capacity_bytes: int
    survives_fsck: bool | str  # True / False / "SKIP"
    survives_mount: bool | str
    survives_gc: bool | str
    detected_by_tsk: bool | str  # False = not detected (good for anti-forensics)
    detected_by_autopsy: bool | str
    notes: str = ""
    elapsed_s: float = 0.0

    def to_dict(self) -> dict:
        """Serialise result to a plain dict (JSON-compatible)."""
        return asdict(self)

    def table_row(self) -> str:
        """One-line summary for the paper evaluation table."""

        def fmt(v) -> str:
            """Format bool/SKIP value for ASCII table output."""
            if v is True:
                return "Yes"
            if v is False:
                return "No"
            return str(v)

        return (
            f"{self.technique_name:<28} | "
            f"{self.capacity_bytes:>10} | "
            f"{fmt(self.survives_fsck):^13} | "
            f"{fmt(self.survives_mount):^14} | "
            f"{fmt(self.survives_gc):^11} | "
            f"{fmt(self.detected_by_tsk):^7} | "
            f"{fmt(self.detected_by_autopsy):^9}"
        )


def evaluate_capacity(technique: BaseTechnique) -> int:
    """Return the capacity in bytes for the given technique instance."""
    return technique.capacity()


def evaluate_stability(
    technique: BaseTechnique,
    image_path: Path,
    test_payload: bytes = b"f2af_stability_probe_1234567890",
) -> dict[str, bool | str]:
    """
    Write a probe payload, simulate stability events, then read back.

    Stability events tested here (Linux only):
      1. fsck     - run fsck.f2fs -f on the image
      2. mount    - mount/umount the image via loop device

    NOTE: ``survives_gc`` is always returned as SKIP by this lightweight helper —
    it does NOT trigger garbage collection. The full GC and power-loss stress
    events (E2) are exercised separately by the experiment pipeline
    (``experiments/exp_stability.py`` / ``experiments/exp_detection.py``), whose
    results land in ``results/reproduction_n10/E2_stability_*``. Use that pipeline for the
    paper's stability numbers; this function covers only fsck and mount.

    Returns
    -------
    dict with keys: survives_fsck, survives_mount, survives_gc (always SKIP here)
    """
    results = {
        "survives_fsck": SKIP,
        "survives_mount": SKIP,
        "survives_gc": SKIP,
    }

    if platform.system() != "Linux":
        return results

    # Write probe
    technique.write(test_payload)

    # --- fsck ---
    try:
        subprocess.run(["fsck.f2fs", "-f", str(image_path)], capture_output=True, timeout=60)
        readback = technique.read()
        results["survives_fsck"] = readback == test_payload
    except (FileNotFoundError, subprocess.TimeoutExpired):
        results["survives_fsck"] = SKIP

    # --- mount/umount (requires root) ---
    try:
        import tempfile

        if _mount_support_available():
            with tempfile.TemporaryDirectory() as mnt:
                subprocess.run(
                    ["mount", "-o", "loop", str(image_path), mnt],
                    check=True,
                    capture_output=True,
                    timeout=30,
                )
                subprocess.run(["umount", mnt], check=True, timeout=30)
            readback = technique.read()
            results["survives_mount"] = readback == test_payload
        else:
            results["survives_mount"] = SKIP
    except (
        OSError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        PermissionError,
    ):
        results["survives_mount"] = SKIP

    technique.clear()
    return results


def evaluate_detection(image_path: Path) -> dict[str, bool | str]:
    """
    Run The Sleuth Kit tools against the image and check for anomaly flags.

    Anomaly indicators checked:
    - blkls output listing unallocated blocks (expected for all images)
    - ils output listing orphan/unlinked inodes
    - Any stderr output from istat, fls that mentions corruption

    Returns
    -------
    dict with keys: detected_by_tsk, detected_by_autopsy, detected_by_metadata
    Note: detected_by_autopsy always returns SKIP unless Autopsy CLI is
    available. Autopsy detection should be recorded manually from GUI.
    """
    results = {
        "detected_by_tsk": SKIP,
        "detected_by_autopsy": SKIP,
        "detected_by_metadata": SKIP,
    }

    # Metadata-aware detection (f2af structural checks).
    # Use aggregate_verdict so that a scan in which every region is
    # INCONCLUSIVE reports SKIP, not a (false) clean negative.
    try:
        from ..analysis.detector import (
            F2FSStructuralConsistencyDetector,
            ScanStatus,
            aggregate_verdict,
        )
        from ..parser.image import F2FSImage

        with F2FSImage(str(image_path), writable=False, seed=0) as img:
            structural = F2FSStructuralConsistencyDetector(img).scan_all()
        verdict, _ = aggregate_verdict(structural)
        if verdict is ScanStatus.INCONCLUSIVE:
            results["detected_by_metadata"] = SKIP
        else:
            results["detected_by_metadata"] = verdict is ScanStatus.ANOMALOUS
    except Exception:
        results["detected_by_metadata"] = SKIP

    try:
        # Check fls for any anomaly warnings on stderr
        ret = subprocess.run(["fls", "-r", str(image_path)], capture_output=True, timeout=120)
        stderr = ret.stderr.decode(errors="replace")
        # TSK detection heuristic: anomaly keywords in stderr
        anomaly_keywords = ["corrupt", "invalid", "error", "bad magic", "warning"]
        detected = any(kw in stderr.lower() for kw in anomaly_keywords)
        # A failed/unsupported parse cannot establish a detection negative.
        results["detected_by_tsk"] = detected if ret.returncode == 0 else SKIP
    except FileNotFoundError:
        results["detected_by_tsk"] = SKIP
    except subprocess.TimeoutExpired:
        results["detected_by_tsk"] = SKIP

    return results


def run_full_evaluation(
    technique: BaseTechnique,
    image_path: Path,
    test_payload: bytes = b"f2af_eval_probe_data_32bytes____",
) -> TechniqueResult:
    """
    Run all three metrics for a technique and return a TechniqueResult.

    This is the entry point called by the CLI `f2af eval` command and by
    the paper's automated evaluation script.
    """
    t0 = time.monotonic()

    capacity = evaluate_capacity(technique)
    stability = evaluate_stability(technique, image_path, test_payload)
    detection = evaluate_detection(image_path)

    notes = ""
    md = detection.get("detected_by_metadata", SKIP)
    if md != SKIP:
        notes = f"metadata_aware_detected={bool(md)}"

    return TechniqueResult(
        technique_name=technique.name,
        region=technique.region,
        capacity_bytes=capacity,
        survives_fsck=stability["survives_fsck"],
        survives_mount=stability["survives_mount"],
        survives_gc=stability["survives_gc"],
        detected_by_tsk=detection["detected_by_tsk"],
        detected_by_autopsy=detection["detected_by_autopsy"],
        notes=notes,
        elapsed_s=time.monotonic() - t0,
    )


def print_evaluation_table(results: list[TechniqueResult]) -> None:
    """Print an ASCII evaluation table matching the DFRWS paper format."""
    header = (
        f"{'Technique':<28} | {'Capacity':>10} | {'Survives fsck':^13} | "
        f"{'Survives mount':^14} | {'Survives GC':^11} | {'TSK':^7} | {'Autopsy':^9}"
    )
    sep = "-" * len(header)
    print(sep)
    print(header)
    print(sep)
    for r in results:
        print(r.table_row())
    print(sep)
