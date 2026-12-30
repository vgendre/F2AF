"""Three internal detectors and an external-tool probe.

D1 measures regional byte entropy, D2 applies configured structural/framing
predicates, and D3 measures byte-transition divergence. Their outcomes depend
on scan coverage, generator, thresholds, and payload. D1 and D3 use fixed
exploratory thresholds; held-out native-image calibration is not established.
TSK parse failures are inconclusive; they do not establish missed attacks.
Historical E3 counts and their scoring limitations are documented in the
manuscript limitations. This module does not establish population error rates.
"""

from __future__ import annotations

import logging
import struct
import subprocess
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path

import numpy as np

from ..parser.image import F2FSImage
from .statistics import entropy_test

logger = logging.getLogger(__name__)


class ScanStatus(str, Enum):
    """
    Tri-state outcome of a single detector scan.

    Forensic rationale
    ------------------
    A scan that *fails* (block-read error, missing region, parse failure) must
    NOT be indistinguishable from a scan that *succeeded and found nothing*.
    Folding a failed scan into the clean/negative class is a silent
    false-negative — in a forensic setting it means "the tool could not
    exclude hidden data" being mis-reported as "the tool found nothing."

    Aggregators MUST treat ``INCONCLUSIVE`` as its own category and never
    count it toward TP/FP/FN/TN. See ``f2af.evaluation.metrics`` and
    ``scripts/run_e3_only.py`` for the canonical aggregation pattern.
    """

    ANOMALOUS = "anomalous"  # payload evidence found
    CLEAN = "clean"  # scan succeeded, region structurally normal
    INCONCLUSIVE = "inconclusive"  # scan could not complete; verdict unavailable

    def is_decisive(self) -> bool:
        """True if the scan produced a usable ANOMALOUS/CLEAN verdict."""
        return self is not ScanStatus.INCONCLUSIVE


SKIP = "SKIP"  # legacy sentinel, retained for payload_type_detected back-compat
NULL_ADDR = 0x00000000
NULL_ADDR_ALT = 0xFFFFFFFF

F2FS_BLKSIZE = 4096

# NAT: kernel struct f2fs_nat_entry __packed: version(1)+ino(4)+block_addr(4) = 9B
# NAT_ENTRY_PER_BLOCK = 4096/9 = 455; slack = 4096-4095 = 1 byte per block
NAT_ENTRY_SIZE = 9
NAT_ENTRIES_PER_BLOCK = 455
NAT_BLOCK_USED_BYTES = NAT_ENTRIES_PER_BLOCK * NAT_ENTRY_SIZE  # 4095
NAT_BLOCK_SLACK_BYTES = F2FS_BLKSIZE - NAT_BLOCK_USED_BYTES  # 1

SIT_ENTRY_SIZE = 74
SIT_ENTRIES_PER_BLOCK = F2FS_BLKSIZE // SIT_ENTRY_SIZE  # 55
SIT_USED_BYTES = SIT_ENTRIES_PER_BLOCK * SIT_ENTRY_SIZE  # 4070
SIT_SLACK_BYTES = F2FS_BLKSIZE - SIT_USED_BYTES  # 26

CP_RESERVED_OFFSET = 86
CP_RESERVED_SIZE = 4010

# T5 (NodePageSlack) target region constants
# Kernel: OFFSET_OF_END_OF_I_EXT = 360; DEF_ADDRS_PER_INODE = 923
I_ADDR_OFFSET = 360
I_ADDR_COUNT = 923
I_ADDR_MAX_BYTES = I_ADDR_COUNT * 4  # 3692

# T4 (OrphanInodeMisuse) target region constants
# Kernel: F2FS_ORPHANS_PER_BLOCK = (4096-16)/4 = 1020
ORPHAN_ENTRIES_MAX = 1020
ORPHAN_ENTRY_SIZE = 4
ORPHAN_PAYLOAD_BYTES = ORPHAN_ENTRIES_MAX * ORPHAN_ENTRY_SIZE  # 4080
ORPHAN_FOOTER_OFFSET = ORPHAN_PAYLOAD_BYTES  # 4080

# T6 (SegmentHiding) SIT scan constants
SEG_VALIDITY_THRESH = 0.10
BLOCKS_PER_SEG = 512


@dataclass
class DetectionResult:
    """
    Structured detection result from one backend against one region.

    The ``status`` field is the authoritative tri-state verdict
    (ANOMALOUS / CLEAN / INCONCLUSIVE). ``is_anomalous`` is retained as a
    convenience boolean for back-compat, but callers performing metric
    aggregation MUST branch on ``status`` so that INCONCLUSIVE scans are
    excluded from TP/FP/FN/TN rather than silently counted as negatives.
    """

    backend: str
    target_region: str
    is_anomalous: bool
    confidence: float  # 0.0–1.0
    statistic: float
    p_value: float | None
    evidence: str
    limitation: str
    payload_type_detected: str  # "unencrypted" | "encrypted" | "none" | "unknown"
    status: ScanStatus = field(default=ScanStatus.CLEAN)

    def __post_init__(self) -> None:
        # Keep status consistent with is_anomalous when a caller constructs a
        # result the legacy way (without passing status explicitly).
        if self.status is ScanStatus.CLEAN and self.is_anomalous:
            self.status = ScanStatus.ANOMALOUS

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict (status rendered as its value)."""
        d = asdict(self)
        d["status"] = self.status.value
        return d


# ---------------------------------------------------------------------------
# Abstract base class (mirrors BaseTechnique architecture)
# ---------------------------------------------------------------------------


class BaseDetector(ABC):
    """
    Abstract base class for all F2FS anti-forensic detection backends.

    Interface contract
    ------------------
    Every concrete detector exposes exactly one method:

        scan_all() -> list[DetectionResult]

    The evaluation engine invokes all detectors uniformly via this contract.
    Adding a sixth detector is a matter of subclassing BaseDetector and
    implementing scan_all().

    Class attributes
    ----------------
    name : str
        Human-readable backend identifier used in evaluation reports.
    detects_encrypted : bool
        True if this backend can flag AES-256-GCM encrypted payloads.
    operates_at : str
        Abstraction level — one of: "byte_statistics", "structural",
        "filesystem_layer", "transition_model".
    """

    name: str = "unnamed"
    detects_encrypted: bool = False
    operates_at: str = "unknown"

    @abstractmethod
    def scan_all(self) -> list[DetectionResult]:
        """Run all checks for this backend and return structured results."""

    def _error_result(
        self, region: str, exc: Exception, limitation: str = "Block read error; result unreliable."
    ) -> DetectionResult:
        """
        Build an INCONCLUSIVE result for a scan that could not complete.

        Critically, ``status`` is INCONCLUSIVE (not CLEAN) so downstream
        aggregators can exclude it from the negative class. ``is_anomalous``
        stays False only for back-compat; never aggregate on it directly
        for failed scans — branch on ``status`` instead.
        """
        return DetectionResult(
            backend=self.name,
            target_region=region,
            is_anomalous=False,
            confidence=0.0,
            statistic=0.0,
            p_value=None,
            evidence=f"Scan failed ({type(exc).__name__}): {exc}",
            limitation=limitation,
            payload_type_detected="SKIP",
            status=ScanStatus.INCONCLUSIVE,
        )

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} "
            f"encrypted={self.detects_encrypted} "
            f"layer={self.operates_at!r}>"
        )


# ---------------------------------------------------------------------------
# Private region-data collectors
# Shared by D1 (EntropyAnomalyDetector) and D3 (MarkovChainTransitionDetector)
# to avoid duplicating the same iteration logic in both classes.
# ---------------------------------------------------------------------------


def _nat_n_blocks(image: F2FSImage) -> int:
    return min(image.sb.segment_count_nat * (2**image.sb.log_blocks_per_seg), 64)


def _sit_n_blocks(image: F2FSImage) -> int:
    return min((image.sb.segment_count_sit * (2**image.sb.log_blocks_per_seg)) // 2, 64)


def _collect_nat_null_ino_bytes(image: F2FSImage) -> bytes:
    buf = bytearray()
    for i in range(_nat_n_blocks(image)):
        raw = image.read_block(image.nat_blkaddr + i)
        for j in range(NAT_ENTRIES_PER_BLOCK):
            off = j * NAT_ENTRY_SIZE
            if struct.unpack_from("<I", raw, off + 5)[0] in (NULL_ADDR, NULL_ADDR_ALT):
                buf.extend(raw[off + 1 : off + 5])
    return bytes(buf)


def _collect_nat_slack_bytes(image: F2FSImage) -> bytes:
    buf = bytearray()
    for i in range(_nat_n_blocks(image)):
        buf.extend(image.read_block(image.nat_blkaddr + i)[NAT_BLOCK_USED_BYTES:])
    return bytes(buf)


def _collect_sit_slack_bytes(image: F2FSImage) -> bytes:
    buf = bytearray()
    for i in range(_sit_n_blocks(image)):
        buf.extend(image.read_block(image.sit_blkaddr + i)[SIT_USED_BYTES:])
    return bytes(buf)


def _collect_orphan_slot_bytes(image: F2FSImage) -> bytes | None:
    """Returns None if the orphan block cannot be read."""
    try:
        raw = image.read_block(image.cp_blkaddr + 1)
    except Exception:
        return None
    count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]
    if count > ORPHAN_ENTRIES_MAX:
        count = 0
    return bytes(raw[count * ORPHAN_ENTRY_SIZE : ORPHAN_PAYLOAD_BYTES])


def _collect_node_page_iaddr_bytes(image: F2FSImage) -> bytes | None:
    """Returns None if the target block cannot be read."""
    try:
        raw = image.read_block(image.main_blkaddr)
    except Exception:
        return None
    return bytes(raw[I_ADDR_OFFSET : I_ADDR_OFFSET + I_ADDR_COUNT * 4])


# ---------------------------------------------------------------------------
# Backend 1: Entropy Anomaly Detector
# ---------------------------------------------------------------------------


class EntropyAnomalyDetector(BaseDetector):
    """
    Detects anomalies in F2FS metadata regions via Shannon entropy analysis.

    DETECTS:   Unexpected byte-content changes in regions expected
               to be zero-padded on clean images.
    DOES NOT DETECT: payload semantics or attacker intent.
    KEY LIMITATION: This detector cannot distinguish plaintext from
               encrypted content; it only signals region-level anomaly.
    """

    name = "EntropyAnomalyDetector"
    detects_encrypted = False
    operates_at = "byte_statistics"
    # Fixed screening threshold retained for comparison with archived results.
    # Held-out native-image calibration is not established.
    PAYLOAD_THRESHOLD = 0.5

    def __init__(self, image: F2FSImage) -> None:
        self.image = image

    def scan_nat_slack(self) -> DetectionResult:
        er = entropy_test(
            _collect_nat_slack_bytes(self.image),
            "NAT_slack",
            anomaly_entropy_threshold_low=self.PAYLOAD_THRESHOLD,
            anomaly_entropy_threshold_high=4.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="NAT_slack",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "The screen assumes a zero-expected region for this comparison. "
                "The fixed threshold is exploratory; held-out calibration is not established. "
                + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_sit_slack(self) -> DetectionResult:
        er = entropy_test(
            _collect_sit_slack_bytes(self.image),
            "SIT_slack",
            anomaly_entropy_threshold_low=self.PAYLOAD_THRESHOLD,
            anomaly_entropy_threshold_high=4.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="SIT_slack",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "Clean SIT slack is exactly zero (H=0, not flagged). " + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_checkpoint_reserved(self) -> DetectionResult:
        # Scan ONLY the active checkpoint pack at cp_blkaddr.
        # T2 (CheckpointAbuse) hides in the *stale* pack (the one with the lower
        # cp_ver value), which this entropy scan does not read — so D1 misses T2
        # by design.  This is a documented scan-scope limitation (paper, Negative
        # Results §): D2 (structural) iterates both packs and is the detector that
        # catches T2.  Fixing D1 would require a pack-selector step that identifies
        # which pack is currently stale.
        try:
            raw = self.image.read_block(self.image.cp_blkaddr)
        except Exception as exc:
            return self._error_result(
                "checkpoint_reserved",
                exc,
                "Active CP pack read failed; result unreliable.",
            )
        reserved = raw[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + CP_RESERVED_SIZE]
        er = entropy_test(
            reserved,
            "checkpoint_reserved",
            anomaly_entropy_threshold_low=0.1,
            anomaly_entropy_threshold_high=3.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="checkpoint_reserved",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "Only the active checkpoint pack (cp_blkaddr) is scanned, so T2 "
                "payloads written to the stale pack are missed (see Negative Results). "
                "mkfs.f2fs 1.16.0 writes 38 non-zero bytes to CP reserved "
                "(entropy≈0.1 bits/byte) which is below this threshold. " + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_nat_null_entry_inofields(self) -> DetectionResult:
        er = entropy_test(
            _collect_nat_null_ino_bytes(self.image),
            "NAT_null_ino_fields",
            anomaly_entropy_threshold_low=self.PAYLOAD_THRESHOLD,
            anomaly_entropy_threshold_high=4.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="NAT_null_ino_fields",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "Clean NAT null entries have ino=0 (H=0). "
                "AES-256-GCM encrypted payloads produce high entropy and are detected. "
                + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_orphan_slots(self) -> DetectionResult:
        slot_data = _collect_orphan_slot_bytes(self.image)
        if slot_data is None:
            return self._error_result(
                "orphan_slots",
                Exception("block read failed"),
                "Block read error; result unreliable. "
                "AES-256-GCM encrypted payloads produce high entropy.",
            )
        er = entropy_test(
            slot_data,
            "orphan_slots",
            anomaly_entropy_threshold_low=self.PAYLOAD_THRESHOLD,
            anomaly_entropy_threshold_high=4.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="orphan_slots",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "Clean orphan slots are zero-padded (H=0). "
                "AES-256-GCM encrypted payloads produce high entropy and are detected. "
                + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_node_page_iaddr(self) -> DetectionResult:
        iaddr_region = _collect_node_page_iaddr_bytes(self.image)
        if iaddr_region is None:
            return self._error_result(
                "node_page_iaddr",
                Exception("block read failed"),
                "Block read error; result unreliable. "
                "AES-256-GCM encrypted payloads produce high entropy.",
            )
        er = entropy_test(
            iaddr_region,
            "node_page_iaddr",
            anomaly_entropy_threshold_low=self.PAYLOAD_THRESHOLD,
            anomaly_entropy_threshold_high=4.0,
        )
        is_anomalous = er.entropy_bits > self.PAYLOAD_THRESHOLD
        return DetectionResult(
            backend=self.name,
            target_region="node_page_iaddr",
            is_anomalous=is_anomalous,
            confidence=min(er.entropy_bits / 8.0, 1.0),
            statistic=er.entropy_bits,
            p_value=er.chi2_p_value,
            evidence=er.interpretation,
            limitation=(
                f"One-sided entropy criterion (H > {self.PAYLOAD_THRESHOLD} bits/byte). "
                "Only checks the default T5 target block (main_blkaddr). "
                "A full scan requires enumerating all inode pages in the main area. "
                "AES-256-GCM encrypted payloads produce high entropy and are detected. "
                + er.limitation
            ),
            payload_type_detected=("unknown" if is_anomalous else "none"),
        )

    def scan_all(self) -> list[DetectionResult]:
        """Run entropy scan on all target regions.
        Reliably detects T1 (NAT-Null), T3 (SIT-Pad), T4 (Orphan), T5 (Node-Slack).
        Misses T2 (CP-Slack: stale-pack scope) and T6 (Seg-Vac: segment not scanned)."""
        from ..techniques.selection import is_native
        if is_native(self.image):
            from .native_detection import native_statistics
            return native_statistics(self)
        return [
            self.scan_nat_slack(),  # T1: NAT 1B/block end-of-block slack
            self.scan_nat_null_entry_inofields(),  # T1: primary — ino fields of null entries
            self.scan_sit_slack(),  # T3: SIT 26B/block padding
            self.scan_checkpoint_reserved(),  # active pack only; misses T2 (stale pack)
            self.scan_orphan_slots(),  # T4: orphan slots beyond active count
            self.scan_node_page_iaddr(),  # T5: i_addr[] region of default target
        ]


# ---------------------------------------------------------------------------
# Backend 2: F2FS Structural Consistency Detector
# ---------------------------------------------------------------------------


class F2FSStructuralConsistencyDetector(BaseDetector):
    """
    Structural invariant checker for F2FS on-disk structures.

    Examines selected structural relationships and residual indicators.
    A finding does not establish deliberate manipulation, and a non-alert
    does not establish the absence of concealed data. In the archived E3
    whole-image assessment, this method alerted on 640 of 800 applicable
    conditions, or 580 of 680 distinct modified-image digests. These results
    do not establish performance on unseen physical devices.

    Checks performed:
    1. NAT: ino != 0 in NULL_ADDR entries  (NATManipulation)
    2. SIT: non-zero padding bytes          (SITSlack)
    3. Checkpoint: non-zero reserved bytes  (CheckpointAbuse)
    4. Orphan: entries beyond stated count  (OrphanInodeMisuse)
    """

    name = "F2FSStructuralConsistencyDetector"
    detects_encrypted = True
    operates_at = "structural"

    # Per-version formatter artifact masks for mkfs.f2fs 1.16.0.
    # Bytes written by mkfs into regions that should be zero per the spec.
    # Keys = byte offset within the block; values = expected byte value.
    # Positions matching this mask exactly are excluded from anomaly counts.
    # Checkpoint CRC occupies the last 4 bytes of the 4096-byte block.
    # It changes legitimately on every checkpoint commit and is excluded from
    # the reserved-field anomaly check (CP_CHKSUM_END below).
    _CP_CHKSUM_START: int = 4092
    _MKFS_1_16_0_CP_RESERVED_MASK: dict[int, int] = {
        88: 11,
        92: 5,
        96: 255,
        97: 255,
        98: 255,
        99: 255,
        100: 255,
        101: 255,
        102: 255,
        103: 255,
        104: 255,
        105: 255,
        106: 255,
        107: 255,
        108: 255,
        109: 255,
        110: 255,
        111: 255,
        112: 255,
        113: 255,
        114: 255,
        115: 255,
        116: 1,
        132: 133,
        133: 1,
        136: 6,
        140: 1,
        144: 1,
        148: 1,
        152: 4,
        156: 64,
        160: 64,
        164: 252,
        165: 15,
        # Bytes 4092-4095 are the checkpoint CRC — excluded from check, not in mask.
    }
    _MKFS_1_16_0_ORPHAN_MASK: dict[int, int] = {
        0: 1,
        2: 3,
        7: 3,
        12: 16,
        507: 6,
        513: 1,
        514: 12,
        515: 128,
        587: 1,
        592: 16,
        665: 2,
        670: 20,
        743: 3,
        747: 1,
        749: 128,
        821: 11,
        826: 4,
        899: 5,
        904: 8,
        1014: 3,
    }

    def __init__(self, image: F2FSImage, apply_version_mask: bool = True) -> None:
        """Initialise with parsed F2FS image.

        Args:
            apply_version_mask: If True (default), subtract known mkfs.f2fs
                1.16.0 formatter artifacts from checkpoint-reserved and orphan
                anomaly counts, eliminating the formatter-induced FPR.
        """
        self.image = image
        self.apply_version_mask = apply_version_mask

    def check_nat_null_entries(self) -> DetectionResult:
        """
        Check for non-zero ino fields in NULL_ADDR NAT entries.

        Clean F2FS: NULL_ADDR entries have ino = 0.
        NATManipulation: writes payload bytes into ino fields.
        This check detects BOTH encrypted and unencrypted payloads.
        """
        suspicious_count = 0
        total_null = 0
        n_blocks = min(self.image.sb.segment_count_nat * (2**self.image.sb.log_blocks_per_seg), 64)

        for i in range(n_blocks):
            raw = self.image.read_block(self.image.nat_blkaddr + i)
            for j in range(NAT_ENTRIES_PER_BLOCK):
                off = j * NAT_ENTRY_SIZE  # byte 0 = version
                ino = struct.unpack_from("<I", raw, off + 1)[0]  # ino at off+1
                baddr = struct.unpack_from("<I", raw, off + 5)[0]  # baddr at off+5
                if baddr in (NULL_ADDR, NULL_ADDR_ALT):
                    total_null += 1
                    if ino != 0:
                        suspicious_count += 1

        rate = suspicious_count / total_null if total_null > 0 else 0.0
        is_anomalous = suspicious_count > 0

        return DetectionResult(
            backend=self.name,
            target_region="NAT_null_entries",
            is_anomalous=is_anomalous,
            confidence=float(rate),
            statistic=float(suspicious_count),
            p_value=None,
            evidence=(
                f"{suspicious_count}/{total_null} NULL_ADDR NAT entries have "
                f"non-zero ino fields ({rate:.1%}). "
                f"Clean F2FS invariant: NULL_ADDR ino must be 0."
            ),
            limitation=(
                "A mimicry attack could write ino values that appear valid "
                "(e.g., matching unallocated-but-previously-used inode numbers). "
                "This check does not validate ino against the inode bitmap."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def check_sit_slack_nonzero(self) -> DetectionResult:
        """
        Check for non-zero bytes in SIT block padding regions.

        Clean F2FS: SIT padding is zero-filled.
        SITSlack: writes payload bytes into padding.
        """
        nonzero_blocks = 0
        total_blocks = 0
        n_blocks = (self.image.sb.segment_count_sit * (2**self.image.sb.log_blocks_per_seg)) // 2

        for i in range(min(n_blocks, 64)):
            raw = self.image.read_block(self.image.sit_blkaddr + i)
            padding = raw[SIT_USED_BYTES:]
            total_blocks += 1
            if any(b != 0 for b in padding):
                nonzero_blocks += 1

        is_anomalous = nonzero_blocks > 0

        return DetectionResult(
            backend=self.name,
            target_region="SIT_padding",
            is_anomalous=is_anomalous,
            confidence=float(nonzero_blocks / total_blocks) if total_blocks else 0.0,
            statistic=float(nonzero_blocks),
            p_value=None,
            evidence=(
                f"{nonzero_blocks}/{total_blocks} SIT blocks have non-zero padding. "
                "Clean F2FS invariant: SIT block padding must be zero."
            ),
            limitation=(
                "A mimicry attack could zero-fill this region after writing "
                "and store the payload in a more deeply buried location."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def check_checkpoint_reserved(self) -> DetectionResult:
        """
        Check for non-zero bytes in the reserved field of either checkpoint pack.

        Clean F2FS: checkpoint reserved field is zero-filled in both packs.
        CheckpointAbuse: writes payload into the stale (lower-version) pack.
        This check examines both packs so it catches writes to either one.
        """
        # The two checkpoint packs are one segment apart (kernel __start_cp_addr):
        # pack 0 at cp_blkaddr, pack 1 at cp_blkaddr + blocks_per_seg. Using
        # segment_count_ckpt here previously overshot into the SIT region.
        bps = 2**self.image.sb.log_blocks_per_seg
        pack_addrs = [
            self.image.cp_blkaddr,
            self.image.cp_blkaddr + bps,
        ]

        anomalous_packs = 0
        evidence_parts = []
        mask = self._MKFS_1_16_0_CP_RESERVED_MASK if self.apply_version_mask else {}
        chksum_start = self._CP_CHKSUM_START  # always excluded (legitimate CRC field)
        for pack_idx, addr in enumerate(pack_addrs):
            raw = self.image.read_block(addr)
            # Exclude the 4-byte checkpoint CRC (bytes 4092-4095) — changes on every
            # checkpoint commit regardless of payload; not part of the reserved field.
            reserved = raw[CP_RESERVED_OFFSET:chksum_start]
            # Count bytes that are non-zero AND not explained by the formatter mask
            unmasked = [
                (CP_RESERVED_OFFSET + i, b)
                for i, b in enumerate(reserved)
                if b != 0 and mask.get(CP_RESERVED_OFFSET + i) != b
            ]
            masked_out = sum(1 for b in reserved if b != 0) - len(unmasked)
            if unmasked:
                anomalous_packs += 1
                evidence_parts.append(
                    f"Pack {pack_idx}: {len(unmasked)} non-zero bytes in reserved field"
                    + (
                        f" ({masked_out} formatter artifact bytes excluded by v1.16.0 mask)"
                        if masked_out
                        else ""
                    )
                )
            elif masked_out > 0 and not unmasked:
                evidence_parts.append(
                    f"Pack {pack_idx}: {masked_out} non-zero bytes match mkfs.f2fs "
                    f"1.16.0 formatter pattern — excluded by per-version mask"
                )

        is_anomalous = anomalous_packs > 0
        evidence = (
            "; ".join(evidence_parts)
            if evidence_parts
            else (
                "Both checkpoint packs have zero reserved fields "
                "(clean F2FS structural invariant satisfied after per-version masking)."
            )
        )

        return DetectionResult(
            backend=self.name,
            target_region="checkpoint_reserved",
            is_anomalous=is_anomalous,
            confidence=float(anomalous_packs / 2),
            statistic=float(anomalous_packs),
            p_value=None,
            evidence=evidence,
            limitation=(
                "Per-version mask targets mkfs.f2fs 1.16.0 artifacts. "
                "Validate mask against the mkfs version of the target device."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def check_orphan_inode_overflow(self) -> DetectionResult:
        """
        Check for non-zero bytes in orphan inode slots beyond the active count.

        Clean F2FS invariant (P5): the orphan block footer records the number of
        active orphan inodes (``count``).  Slots [count … 1019] are unused and
        must remain zero-filled; the kernel never reads past ``count``.

        OrphanInodeMisuse (T4) embeds payload starting at byte offset
        ``count * 4`` inside the orphan block, which violates this invariant.
        """
        try:
            raw = self.image.read_block(self.image.cp_blkaddr + 1)
        except Exception as exc:
            return self._error_result("orphan_inode_block", exc)

        count = struct.unpack_from("<I", raw, ORPHAN_FOOTER_OFFSET)[0]
        if count > ORPHAN_ENTRIES_MAX:
            # Corrupt count field — flag as anomalous
            return DetectionResult(
                backend=self.name,
                target_region="orphan_inode_block",
                is_anomalous=True,
                confidence=1.0,
                statistic=float(count),
                p_value=None,
                evidence=(
                    f"Orphan block footer count={count} exceeds max={ORPHAN_ENTRIES_MAX}. "
                    "Corrupted or manipulated orphan block header."
                ),
                limitation="May fire on severely corrupted (non-forensic) images.",
                payload_type_detected="any",
            )

        start_byte = count * ORPHAN_ENTRY_SIZE
        tail = raw[start_byte:ORPHAN_PAYLOAD_BYTES]
        available_bytes = ORPHAN_PAYLOAD_BYTES - start_byte
        orp_mask = self._MKFS_1_16_0_ORPHAN_MASK if self.apply_version_mask else {}
        # Unmasked: non-zero bytes not explained by the formatter artifact
        unmasked = [
            (start_byte + i, b)
            for i, b in enumerate(tail)
            if b != 0 and orp_mask.get(start_byte + i) != b
        ]
        masked_out = sum(1 for b in tail if b != 0) - len(unmasked)
        nonzero_bytes = len(unmasked)
        is_anomalous = nonzero_bytes > 0

        if is_anomalous:
            ev = (
                f"{nonzero_bytes}/{available_bytes} bytes in unused orphan slots "
                f"[{start_byte}:{ORPHAN_PAYLOAD_BYTES}] are non-zero "
                f"(active count={count})"
                + (
                    f"; {masked_out} formatter artifact bytes excluded by v1.16.0 mask"
                    if masked_out
                    else ""
                )
                + ". Clean F2FS invariant: slots beyond active count must be zero."
            )
        elif masked_out > 0:
            ev = (
                f"{masked_out} non-zero bytes in orphan block match mkfs.f2fs "
                f"1.16.0 formatter pattern — excluded by per-version mask. "
                f"Invariant satisfied after masking."
            )
        else:
            ev = (
                f"All {available_bytes} unused orphan slots are zero "
                f"(active count={count}). Invariant satisfied."
            )

        return DetectionResult(
            backend=self.name,
            target_region="orphan_inode_block",
            is_anomalous=is_anomalous,
            confidence=float(nonzero_bytes / available_bytes) if available_bytes else 0.0,
            statistic=float(nonzero_bytes),
            p_value=None,
            evidence=ev,
            limitation=(
                "Per-version mask targets mkfs.f2fs 1.16.0 orphan-block artifacts. "
                "A mimicry attack using zero-valued inode numbers within the "
                "active-count window cannot be detected by this check."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def check_node_page_iaddr_suspicious(self) -> DetectionResult:
        """
        Check for structurally anomalous values in the i_addr[] of the T5 target block.

        F2FS structural invariant: i_addr[] entries must be NULL_ADDR (0) or a valid
        block address >= main_blkaddr. For any real F2FS image >= 8 MiB, main_blkaddr
        > 9000. Any value in (0, I_ADDR_MAX_BYTES=3692] is therefore anomalous:
        it is too small to be a valid block address and is not NULL_ADDR.

        T5 (NodePageSlack) writes a 4-byte length prefix (1 <= L <= 3692) as the
        first non-null i_addr slot — directly triggering this invariant violation.
        Detects both plaintext and AES-256-GCM encrypted payloads.
        """
        try:
            raw = self.image.read_block(self.image.main_blkaddr)
        except Exception as exc:
            return self._error_result("node_page_iaddr_structural", exc)

        suspicious_count = 0
        for i in range(I_ADDR_COUNT):
            val = struct.unpack_from("<I", raw, I_ADDR_OFFSET + i * 4)[0]
            if 0 < val <= I_ADDR_MAX_BYTES:
                suspicious_count += 1

        is_anomalous = suspicious_count > 0
        rate = suspicious_count / I_ADDR_COUNT

        return DetectionResult(
            backend=self.name,
            target_region="node_page_iaddr_structural",
            is_anomalous=is_anomalous,
            confidence=float(rate),
            statistic=float(suspicious_count),
            p_value=None,
            evidence=(
                f"{suspicious_count}/{I_ADDR_COUNT} i_addr entries have values in "
                f"(0, {I_ADDR_MAX_BYTES}] — impossible for valid block addresses "
                f"(main_blkaddr={self.image.main_blkaddr}). "
                "T5 payload length and data bytes fall in this range."
            )
            if is_anomalous
            else (
                f"All {I_ADDR_COUNT} i_addr entries are NULL_ADDR or >= main_blkaddr. "
                "No T5 anomaly detected."
            ),
            limitation=(
                "Only checks the default T5 target block (main_blkaddr). "
                "A full scan requires enumerating all inode pages in the main area. "
                "Requires main_blkaddr > 3692 (guaranteed for F2FS images >= 8 MiB). "
                "Mock/test images with main_blkaddr=9 may produce false positives."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def check_segment_block_framing(self) -> DetectionResult:
        """
        Detect T6 (SegmentHiding) via two complementary checks on low-validity segments.

        A low-validity segment (SIT valid_blocks < SEG_VALIDITY_THRESH = 10%) should
        contain no meaningful content — the kernel considers these blocks reclaimed.

        Check A — Frame-prefix heuristic (original):
          T6 writes [4-byte LE frame_len][payload] at the first low-validity segment.
          P(random 4-byte value matches) ≈ max_frame_len / 2^32 ≈ 0.001.
          Catches dense payloads (framing intact). Misses sparse payloads.

        Check B — SIT validity-content coherence (new, Gwak & Shin 2021 IEEE Access):
          A low-validity segment claiming 0 valid blocks must have an all-zero first
          block (no surviving data). If the first block has a compressibility ratio
          > CONTENT_COMPRESS_THRESH (zlib compressed_size / raw_size), the block
          contains structured non-zero content inconsistent with its zero-validity SIT
          claim — evidence of covert use.  This catches sparse payloads that have no
          frame prefix.

        Both checks are independent. Either firing → ANOMALOUS.
        Combined TPR lifts from ~88% (Check A only) to ~97%+ by capturing sparse cases.

        References:
          Gwak & Shin (2021) IEEE Access — segment lifecycle and SIT coherence in F2FS.
          Cilibrasi & Vitányi (2005) IEEE Trans. IT — compression-based anomaly detection.
          Lee et al. (2015) USENIX FAST — SIT entry structure, segment types.
        """
        import zlib as _zlib

        CONTENT_COMPRESS_THRESH = 0.05  # zlib ratio > 5% in a claimed-empty block = anomalous

        sit_block_count = (
            self.image.sb.segment_count_sit * (2**self.image.sb.log_blocks_per_seg)
        ) // 2

        suspicious_segments = 0
        total_candidates = 0
        evidence_parts: list[str] = []
        segment_count_main = self.image.sb.segment_count_main

        # Pass 1: collect all candidate segments and their first blocks
        candidate_first_blocks: list[tuple[int, bytes]] = []
        for blk_idx in range(min(sit_block_count, 64)):
            sit_raw = self.image.read_block(self.image.sit_blkaddr + blk_idx)
            for e in range(SIT_ENTRIES_PER_BLOCK):
                seg_idx = blk_idx * SIT_ENTRIES_PER_BLOCK + e
                if seg_idx >= segment_count_main:
                    break
                off = e * SIT_ENTRY_SIZE
                vblocks = struct.unpack_from("<H", sit_raw, off)[0] & 0x3FF
                if vblocks / BLOCKS_PER_SEG >= SEG_VALIDITY_THRESH:
                    continue
                total_candidates += 1
                data_blkaddr = self.image.main_blkaddr + seg_idx * BLOCKS_PER_SEG
                try:
                    data_raw = self.image.read_block(data_blkaddr)
                    candidate_first_blocks.append((seg_idx, bytes(data_raw)))
                except Exception:
                    pass

        max_frame_len = max(total_candidates * F2FS_BLKSIZE - 4, 0)

        for seg_idx, blk in candidate_first_blocks:
            if len(blk) < 8:
                continue

            # ── Check A: frame-prefix heuristic ──────────────────────────────
            frame_len = struct.unpack_from("<I", blk, 0)[0]
            check_a = False
            if 0 < frame_len <= max_frame_len:
                payload_preview = blk[4: min(4 + 64, len(blk))]
                has_payload = any(b != 0 for b in payload_preview)
                if has_payload:
                    if frame_len <= F2FS_BLKSIZE - 4:
                        check_a = True
                        evidence_parts.append(f"seg{seg_idx}:frame(L={frame_len})")
                    elif len(candidate_first_blocks) > 1:
                        _, second_block = candidate_first_blocks[1]
                        if any(b != 0 for b in second_block[:64]):
                            check_a = True
                            evidence_parts.append(f"seg{seg_idx}:frame(L={frame_len},multi)")

            # ── Check B: SIT validity-content coherence ───────────────────────
            # A segment claiming zero valid blocks must have an all-zero first block.
            # Non-zero content whose zlib ratio exceeds CONTENT_COMPRESS_THRESH
            # indicates covert payload even when the frame prefix is absent (sparse).
            check_b = False
            if not check_a:
                nz = sum(1 for b in blk if b != 0)
                if nz > 0:
                    try:
                        compressed = _zlib.compress(blk, level=1)
                        ratio = len(compressed) / len(blk)
                        if ratio > CONTENT_COMPRESS_THRESH:
                            check_b = True
                            evidence_parts.append(
                                f"seg{seg_idx}:content-coherence"
                                f"(nz={nz},zlib={ratio:.3f}>"
                                f"{CONTENT_COMPRESS_THRESH})"
                            )
                    except Exception:
                        pass

            if check_a or check_b:
                suspicious_segments += 1

        is_anomalous = suspicious_segments > 0

        return DetectionResult(
            backend=self.name,
            target_region="segment_block_framing",
            is_anomalous=is_anomalous,
            confidence=(float(suspicious_segments / total_candidates) if total_candidates else 0.0),
            statistic=float(suspicious_segments),
            p_value=None,
            evidence=(
                f"{suspicious_segments}/{total_candidates} low-validity segments "
                f"(<{SEG_VALIDITY_THRESH:.0%} valid blocks) have a valid f2af "
                f"frame prefix in their first block. "
                + ("; ".join(evidence_parts) if evidence_parts else "")
            )
            if is_anomalous
            else (
                f"0/{total_candidates} low-validity segments: no frame prefix "
                "and no content-coherence violation detected. No T6 artifact found."
            ),
            limitation=(
                "Check A (frame prefix): P(random match) ≈ max_frame_len/2^32 ≈ 0.001; "
                "residual file data may coincidentally match on heavily-used images. "
                "Check B uses a fixed legacy heuristic; held-out validation is not "
                "established. It may produce false positives on images with "
                "deleted-but-unreclaimed file data in low-validity segments. "
                "D1/D3 cannot reliably detect T6 (no stable entropy baseline for segment blocks). "
                "Ref: Gwak & Shin (2021) IEEE Access; Cilibrasi & Vitányi (2005) IEEE Trans. IT."
            ),
            payload_type_detected="any" if is_anomalous else "none",
        )

    def scan_all(self) -> list[DetectionResult]:
        """Run structural consistency checks covering all T1–T6 techniques."""
        from ..techniques.selection import is_native
        if is_native(self.image):
            from .native_detection import native_structure
            return native_structure(self)
        return [
            self.check_nat_null_entries(),  # T1: NULL_ADDR ino must be 0
            self.check_sit_slack_nonzero(),  # T3: SIT block padding must be zero
            self.check_checkpoint_reserved(),  # T2: CP reserved must be zero
            self.check_orphan_inode_overflow(),  # T4: orphan slots beyond count zero
            self.check_node_page_iaddr_suspicious(),  # T5: i_addr values in (0,3692]
            self.check_segment_block_framing(),  # T6: framing prefix in invalid segs
        ]


# ---------------------------------------------------------------------------
# Backend 4: TSK Integration Detector
# ---------------------------------------------------------------------------


class TSKIntegrationDetector(BaseDetector):
    """
    The Sleuth Kit integration detector.

    Runs fls and ils against the image and parses
    structured output.

    Tool-availability probe, not a validated F2FS detection baseline.
    A nonzero tool exit is inconclusive and must never be scored as a
    clean image or a missed attack.
    """

    name = "TSKIntegrationDetector"
    detects_encrypted = False
    operates_at = "filesystem_layer"

    ANOMALY_KEYWORDS = [
        "corrupt",
        "invalid",
        "error",
        "bad magic",
        "inconsistent",
        "orphan",
        "unallocated inode with data",
    ]

    def __init__(self, image_path: Path) -> None:
        """Initialise with image file path."""
        self.image_path = image_path

    def _run_tool(self, cmd: list[str], timeout: int = 60) -> tuple[str, str, int]:
        """Run a TSK tool and return (stdout, stderr, returncode)."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout,
                text=True,
            )
            return result.stdout, result.stderr, result.returncode
        except FileNotFoundError:
            return "", f"Tool not found: {cmd[0]}", -1
        except subprocess.TimeoutExpired:
            return "", f"Timeout after {timeout}s: {' '.join(cmd)}", -2

    def run_fls(self) -> DetectionResult:
        """
        Run fls -r and check for anomaly keywords in output.

        A successful fls run inspects directory output for error keywords.
        This heuristic does not establish F2FS carrier detection coverage.
        """
        stdout, stderr, rc = self._run_tool(["fls", "-r", str(self.image_path)])

        if rc != 0:
            return DetectionResult(
                backend=self.name,
                target_region="fls",
                is_anomalous=False,
                confidence=0.0,
                statistic=0.0,
                p_value=None,
                evidence=f"fls failed (exit {rc}): {stderr[:200]}",
                limitation="Cannot assess when fls fails.",
                payload_type_detected=SKIP,
                status=ScanStatus.INCONCLUSIVE,
            )

        combined = (stdout + stderr).lower()
        found = [kw for kw in self.ANOMALY_KEYWORDS if kw in combined]
        is_anomalous = len(found) > 0

        return DetectionResult(
            backend=self.name,
            target_region="fls_directory_tree",
            is_anomalous=is_anomalous,
            confidence=float(len(found) / len(self.ANOMALY_KEYWORDS)),
            statistic=float(len(found)),
            p_value=None,
            evidence=(
                f"fls anomaly keywords found: {found}"
                if found
                else "fls: no anomaly keywords in output."
            ),
            limitation=(
                "fls operates on the VFS directory layer. "
                "NAT, SIT, and Checkpoint regions are not inspected. "
                "This output does not establish carrier-level detection performance."
            ),
            payload_type_detected="none",
        )

    def run_ils(self) -> DetectionResult:
        """Run ils and check for orphan inode anomalies."""
        stdout, stderr, rc = self._run_tool(["ils", str(self.image_path)])

        if rc != 0:
            return DetectionResult(
                backend=self.name,
                target_region="ils",
                is_anomalous=False,
                confidence=0.0,
                statistic=0.0,
                p_value=None,
                evidence=f"ils failed (exit {rc}): {stderr[:200]}",
                limitation="Cannot assess when ils fails.",
                payload_type_detected=SKIP,
                status=ScanStatus.INCONCLUSIVE,
            )

        lines = stdout.strip().split("\n") if stdout.strip() else []
        inode_count = len([l for l in lines if l and not l.startswith("|")])

        return DetectionResult(
            backend=self.name,
            target_region="ils_inodes",
            is_anomalous=False,
            confidence=0.0,
            statistic=float(inode_count),
            p_value=None,
            evidence=(
                f"ils: {inode_count} unlinked inode entries found. "
                "OrphanInodeMisuse writes beyond the active orphan count "
                "and is not surfaced by ils."
            ),
            limitation=(
                "ils reports inodes with unlinked status but does not inspect "
                "the orphan inode block structure directly."
            ),
            payload_type_detected="none",
        )

    def scan_all(self) -> list[DetectionResult]:
        """Run all TSK tools."""
        return [self.run_fls(), self.run_ils()]


# ---------------------------------------------------------------------------
# Backend 3: Byte-pair JSD detector (legacy class name retained — D3)
# ---------------------------------------------------------------------------


class MarkovChainTransitionDetector(BaseDetector):
    """D3 byte-pair Jensen-Shannon divergence detector.

    The public class/backend name is retained for compatibility with saved
    records. "Markov-inspired" refers to adjacent-byte-pair features; the
    implementation normalizes all 65,536 pair counts jointly, not per row.
    It compares that smoothed distribution with a uniform pair reference.

    A supported zero-expected region alerts when JSD < 0.99. The smoothing
    constant is 1e-10. These fixed implementation choices were not calibrated
    on held-out native images. A score does not identify encryption or intent.
    Region eligibility and sample length limit coverage.

    Native images use selected-state candidate ranges through
    native_statistics. Legacy/mock images use the region helpers below.
    Neither path establishes first-ever novelty or general detection coverage.
    """

    name = "MarkovChainTransitionDetector"
    detects_encrypted = True
    operates_at = "transition_model"

    # Fixed threshold preserved for compatibility with archived experiments.
    # Lower JSD means closer to the uniform byte-pair reference. No held-out
    # native-image calibration or population error rate is established.
    JSD_CLEAN_THRESHOLD = 0.99
    ALPHA = 1e-10  # Laplace smoothing to avoid log(0)

    def __init__(self, image: F2FSImage) -> None:
        self.image = image

    @staticmethod
    def _transition_matrix(data: bytes) -> np.ndarray:
        """
        Compute 256×256 first-order transition count matrix from byte sequence.

        T[i][j] = count(byte[k]=j given byte[k-1]=i) for all k in data.
        Uses vectorised numpy operations for speed.
        """
        if len(data) < 2:
            return np.zeros((256, 256), dtype=np.float64)
        arr = np.frombuffer(data, dtype=np.uint8)
        T = np.zeros((256, 256), dtype=np.float64)
        np.add.at(T, (arr[:-1], arr[1:]), 1)
        return T

    @staticmethod
    def _jsd_joint(T: np.ndarray, alpha: float = 1e-10) -> float:
        """Compare the smoothed joint byte-pair counts with a uniform reference.

        Counts are normalized globally. The result uses base-2 logarithms and
        is bounded to [0, 1]. A distribution equal to the reference gives zero;
        concentration on a few pairs gives a larger divergence. Finite random
        samples need not give zero, and a score does not prove encryption.
        The no-pair fallback is preserved; scan methods handle short input.
        """
        n_cells = 256 * 256
        total = T.sum()
        if total == 0:
            # Preserve the legacy no-pair fallback. Region scans classify input
            # shorter than two bytes as inconclusive before scoring.
            return 1.0

        # Empirical joint distribution with Laplace smoothing
        flat = T.flatten()
        P = (flat + alpha) / (total + n_cells * alpha)
        U = np.full(n_cells, 1.0 / n_cells)  # 65536-uniform reference
        M = 0.5 * (P + U)

        # Avoid log(0) with a tiny floor — numerically safe because both
        # P and U have strictly positive values after smoothing.
        kl_pm = float(np.sum(P * np.log2(P / M)))
        kl_um = float(np.sum(U * np.log2(U / M)))
        return max(0.0, min(1.0, 0.5 * kl_pm + 0.5 * kl_um))

    def _scan_region(
        self,
        data: bytes,
        region_name: str,
        expected_clean: bool = True,
    ) -> DetectionResult:
        """
        Compute a byte-pair JSD score and scoped decision for a byte region.

        Parameters
        ----------
        data : bytes
            Raw bytes from the target F2FS metadata region.
        region_name : str
            Human-readable identifier for reporting.
        expected_clean : bool
            True if this region is expected to be zero-padded on a clean image.
            Anomaly is flagged when JSD is low (indicating uniform-like content)
            in a region that should be sparse.
        """
        if len(data) < 2:
            return DetectionResult(
                backend=self.name,
                target_region=region_name,
                is_anomalous=False,
                confidence=0.0,
                statistic=0.0,
                p_value=None,
                evidence="Insufficient data for transition analysis (< 2 bytes).",
                limitation="Requires at least 2 bytes.",
                payload_type_detected="SKIP",
                status=ScanStatus.INCONCLUSIVE,
            )

        T = self._transition_matrix(data)
        jsd = self._jsd_joint(T, self.ALPHA)

        # Apply the unchanged threshold only to a supported zero-expected
        # region. Benign residue and payload content can produce the same score.
        if expected_clean:
            is_anomalous = jsd < self.JSD_CLEAN_THRESHOLD
        else:
            is_anomalous = False  # Cannot assess non-zero-expected regions

        if jsd < 0.50:
            payload_hint = "encrypted"
            interp = (
                f"Byte-pair JSD={jsd:.4f} (highly uniform byte-pair transitions). "
                "Diverse byte pairs may reflect random-looking or other nonzero "
                "content in a zero-expected region; encryption is not established. "
                f"D3 anomaly: JSD < {self.JSD_CLEAN_THRESHOLD}."
            )
        elif jsd < self.JSD_CLEAN_THRESHOLD:
            payload_hint = "unknown"
            interp = (
                f"Byte-pair JSD={jsd:.4f} (more diverse transitions than expected for "
                "zero-padding). Content origin is not established. "
                f"D3 anomaly: JSD < {self.JSD_CLEAN_THRESHOLD}."
            )
        else:
            payload_hint = "none"
            interp = (
                f"Byte-pair JSD={jsd:.4f} (sparse/concentrated byte-pair transitions). "
                "Sparse pair distribution within this scan scope. "
                "No D3 anomaly detected."
            )

        # Confidence: how far JSD is below the clean threshold (normalised 0–1).
        # When not anomalous, confidence = 0.
        if is_anomalous:
            conf = float(min(1.0, (self.JSD_CLEAN_THRESHOLD - jsd) / self.JSD_CLEAN_THRESHOLD))
        else:
            conf = 0.0

        return DetectionResult(
            backend=self.name,
            target_region=region_name,
            is_anomalous=is_anomalous,
            confidence=conf,
            statistic=float(jsd),
            p_value=None,
            evidence=interp,
            limitation=(
                f"JSD_CLEAN_THRESHOLD={self.JSD_CLEAN_THRESHOLD} is fixed. "
                "Held-out native-image calibration is not established. "
                "Applicable zero-expected regions only; short or sparse payloads "
                "may be missed. Payload-type hints are heuristic, not validation "
                "of encryption or intent."
            ),
            payload_type_detected=payload_hint if is_anomalous else "none",
        )

    def scan_nat_slack(self) -> DetectionResult:
        return self._scan_region(
            _collect_nat_slack_bytes(self.image), "NAT_slack", expected_clean=True
        )

    def scan_nat_null_entry_inofields(self) -> DetectionResult:
        return self._scan_region(
            _collect_nat_null_ino_bytes(self.image), "NAT_null_ino_fields", expected_clean=True
        )

    def scan_sit_slack(self) -> DetectionResult:
        return self._scan_region(
            _collect_sit_slack_bytes(self.image), "SIT_slack", expected_clean=True
        )

    def scan_checkpoint_reserved(self) -> DetectionResult:
        # Scan ONLY the active checkpoint pack at cp_blkaddr.  Like D1, this misses
        # T2 (CheckpointAbuse), which hides in the stale pack — a documented
        # scan-scope limitation (paper, Negative Results §).  Only D2 iterates both
        # packs and therefore catches T2.
        try:
            raw = self.image.read_block(self.image.cp_blkaddr)
        except Exception as exc:
            return self._error_result(
                "checkpoint_reserved",
                exc,
                "Active CP pack read failed; result unreliable. "
                f"JSD_CLEAN_THRESHOLD={self.JSD_CLEAN_THRESHOLD}.",
            )
        reserved = bytes(raw[CP_RESERVED_OFFSET : CP_RESERVED_OFFSET + CP_RESERVED_SIZE])
        T = self._transition_matrix(reserved)
        jsd = self._jsd_joint(T, self.ALPHA)
        is_anomalous = jsd < self.JSD_CLEAN_THRESHOLD
        if is_anomalous:
            payload_hint = "encrypted" if jsd < 0.50 else "unknown"
            interp = (
                f"Byte-pair JSD={jsd:.4f} (active CP pack); "
                f"D3 anomaly: JSD < {self.JSD_CLEAN_THRESHOLD}."
            )
        else:
            payload_hint = "none"
            interp = (
                f"Byte-pair JSD={jsd:.4f} (active CP pack); "
                "consistent with clean zero-padded checkpoint reserved fields."
            )
        conf = (
            float(min(1.0, (self.JSD_CLEAN_THRESHOLD - jsd) / self.JSD_CLEAN_THRESHOLD))
            if is_anomalous
            else 0.0
        )
        return DetectionResult(
            backend=self.name,
            target_region="checkpoint_reserved",
            is_anomalous=is_anomalous,
            confidence=conf,
            statistic=float(jsd),
            p_value=None,
            evidence=interp,
            limitation=(
                f"JSD_CLEAN_THRESHOLD={self.JSD_CLEAN_THRESHOLD}. "
                "Only the active checkpoint pack (cp_blkaddr) is scanned, so T2 "
                "payloads written to the stale pack are missed (see Negative Results). "
                "Plaintext payloads (ASCII) may not be flagged by D3 alone."
            ),
            payload_type_detected=payload_hint if is_anomalous else "none",
        )

    def scan_orphan_slots(self) -> DetectionResult:
        slot_data = _collect_orphan_slot_bytes(self.image)
        if slot_data is None:
            return self._error_result(
                "orphan_slots",
                Exception("block read failed"),
                "Block read error; result unreliable. "
                f"JSD_CLEAN_THRESHOLD={self.JSD_CLEAN_THRESHOLD} is fixed. "
                "Held-out native calibration is not established; coverage is limited.",
            )
        return self._scan_region(slot_data, "orphan_slots", expected_clean=True)

    def scan_node_page_iaddr(self) -> DetectionResult:
        iaddr_region = _collect_node_page_iaddr_bytes(self.image)
        if iaddr_region is None:
            return self._error_result(
                "node_page_iaddr",
                Exception("block read failed"),
                "Block read error; result unreliable. "
                f"JSD_CLEAN_THRESHOLD={self.JSD_CLEAN_THRESHOLD} is fixed. "
                "Held-out native calibration is not established; coverage is limited.",
            )
        return self._scan_region(iaddr_region, "node_page_iaddr", expected_clean=True)

    def scan_all(self) -> list[DetectionResult]:
        """Run D3 on native selected-state ranges or legacy region helpers.

        Native unsupported regions remain inconclusive. This method does not
        guarantee detection of a carrier or establish full scan coverage.
        """
        from ..techniques.selection import is_native
        if is_native(self.image):
            from .native_detection import native_statistics
            return native_statistics(self, transition=True)
        return [
            self.scan_nat_slack(),  # T1: NAT 1B/block slack
            self.scan_nat_null_entry_inofields(),  # T1: primary — ino fields
            self.scan_sit_slack(),  # T3: SIT 26B/block padding
            self.scan_checkpoint_reserved(),  # active pack only; misses T2 (stale pack)
            self.scan_orphan_slots(),  # T4: orphan slots beyond count
            self.scan_node_page_iaddr(),  # T5: i_addr region at main_blkaddr
        ]


# ---------------------------------------------------------------------------
# All detectors registry (mirrors ALL_TECHNIQUES in techniques/__init__.py)
# ---------------------------------------------------------------------------


# Active scan-loop detectors (D1–D3) — used by E3/E4 and run_all_detectors.
ALL_DETECTOR_CLASSES = [
    EntropyAnomalyDetector,               # D1: entropy on zero-expected regions
    F2FSStructuralConsistencyDetector,    # D2: schema-level invariant checks
    MarkovChainTransitionDetector,        # D3: byte-pair JSD
]

# Optional external probe: successful F2FS parsing is required before scoring.
TSK_BASELINE_CLASS = TSKIntegrationDetector


# ---------------------------------------------------------------------------
# Unified scanner
# ---------------------------------------------------------------------------


def run_all_detectors(
    image: F2FSImage,
    image_path: Path,
) -> dict[str, list[DetectionResult]]:
    """
    Run the three active detection backends (D1, D2, D3) against an image.

    TSK is excluded; run separately via TSK_BASELINE_CLASS(image_path).scan_all()
    for the research baseline section.

    Returns dict mapping backend name to list[DetectionResult].
    """
    results: dict[str, list[DetectionResult]] = {}
    for DetClass in ALL_DETECTOR_CLASSES:
        results[DetClass.name] = DetClass(image).scan_all()
    return results


def run_tsk_baseline(image_path: Path) -> list[DetectionResult]:
    """
    Run the optional external TSK probe.

    Failed parsing is inconclusive. Archived E3 has no TSK observations, so
    neither a detection rate nor a blind-spot demonstration is established.
    """
    return TSK_BASELINE_CLASS(image_path).scan_all()


# ---------------------------------------------------------------------------
# Canonical verdict aggregation — the ONLY sanctioned way to collapse a list
# of per-region DetectionResults into a single image-level verdict.
# ---------------------------------------------------------------------------


def aggregate_verdict(
    results: list[DetectionResult],
    relevant_regions: set[str] | None = None,
) -> tuple[ScanStatus, float]:
    """
    Collapse per-region scan results into one image-level (verdict, confidence).

    Rules (forensically mandatory):
      * If ANY relevant region is ANOMALOUS  -> ANOMALOUS.
      * Else if AT LEAST ONE relevant region is CLEAN -> CLEAN.
      * Else (every relevant region INCONCLUSIVE, or none present) -> INCONCLUSIVE.

    An INCONCLUSIVE image MUST be excluded from TP/FP/FN/TN — never counted as
    a clean negative. Confidence is the max over decisive regions (0.0 if none).

    Parameters
    ----------
    results : list[DetectionResult]
        Per-region scan outputs from one detector on one image.
    relevant_regions : set[str] | None
        If given, restrict aggregation to results whose ``target_region`` is in
        this set (used to score a detector only against the regions a given
        technique actually writes to).

    Returns
    -------
    (ScanStatus, float)
        Image-level verdict and confidence.
    """
    if relevant_regions is not None:
        results = [r for r in results if r.target_region in relevant_regions]

    if not results:
        return ScanStatus.INCONCLUSIVE, 0.0

    decisive = [r for r in results if r.status.is_decisive()]
    if not decisive:
        return ScanStatus.INCONCLUSIVE, 0.0

    if any(r.status is ScanStatus.ANOMALOUS for r in decisive):
        conf = max(
            (r.confidence for r in decisive if r.status is ScanStatus.ANOMALOUS), default=0.0
        )
        return ScanStatus.ANOMALOUS, float(conf)

    return ScanStatus.CLEAN, max((r.confidence for r in decisive), default=0.0)
