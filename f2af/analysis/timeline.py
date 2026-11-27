"""Exploratory timeline generation from extracted F2FS inode metadata.

Emits M/A/C events and body/CSV/JSON/HTML output. Birth time may exist in F2FS
extended attributes but is not decoded by the current extractor. The body-file
format retains its birth-time column as zero for compatibility.

Timestamp ordering, epoch-zero values and second-resolution equality are
heuristic observations. They can reflect legitimate software, clock settings,
mount policies, restoration or corruption; they do not establish timestomping,
historical authenticity or intent. These heuristics were not calibrated or
validated as a general anomaly classifier in E1–E4.
"""

from __future__ import annotations

import csv
import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..parser.image import F2FSImage
from .metadata_recovery import InodeRecord, recover_metadata

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Timeline event
# ---------------------------------------------------------------------------


@dataclass
class TimelineEvent:
    """
    One M/A/C timestamp event tied to an inode.

    Multiple events can reference the same inode (one per timestamp type).
    """

    timestamp_s: int
    timestamp_ns: int
    timestamp_iso: str
    event_type: str  # "M", "A", "C"
    nid: int
    file_type: str
    mode_str: str
    uid: int
    gid: int
    i_size: int
    name: str
    pino: int
    is_deleted: bool | None
    anomaly: str

    @property
    def posix_ts(self) -> float:
        return self.timestamp_s + self.timestamp_ns / 1e9

    def to_dict(self) -> dict:
        d = asdict(self)
        d["posix_ts"] = self.posix_ts
        return d

    def csv_row(self) -> list:
        return [
            self.timestamp_iso,
            self.event_type,
            self.nid,
            self.name,
            self.file_type,
            self.mode_str,
            self.uid,
            self.gid,
            self.i_size,
            self.pino,
            "deleted" if self.is_deleted is True else "active" if self.is_deleted is False else "unverified",
            self.anomaly,
        ]


@dataclass
class AnomalyRecord:
    """Timestamp anomaly found during timeline analysis."""

    nid: int
    name: str
    anomaly_type: str
    description: str
    mtime: str
    atime: str
    ctime: str
    is_deleted: bool | None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TimelineReport:
    """Complete timeline report for one F2FS image."""

    image_path: str
    image_sha256: str
    total_inodes: int
    active_inodes: int
    deleted_inodes: int
    anomaly_count: int
    earliest_event: str | None
    latest_event: str | None
    unverified_inodes: int = 0
    events: list[TimelineEvent] = field(default_factory=list)
    anomalies: list[AnomalyRecord] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------


def _detect_anomalies(records: list[InodeRecord]) -> list[AnomalyRecord]:
    """
    Apply timestamp anomaly heuristics to all inode records.

    The project heuristics are uncalibrated observations, not proof of intent.
    """
    anomalies: list[AnomalyRecord] = []

    for r in records:
        if r.mtime_s == 0 and r.ctime_s == 0:
            continue  # skip zero-initialised entries

        # Heuristic 1: mtime > ctime (timestomping)
        if r.mtime_s > 0 and r.ctime_s > 0 and r.mtime_s > r.ctime_s + 1:
            anomalies.append(
                AnomalyRecord(
                    nid=r.nid,
                    name=r.name,
                    anomaly_type="TIMESTOMP_MTIME_GT_CTIME",
                    description=(
                        f"mtime ({r.mtime}) is after ctime ({r.ctime}). "
                        "The timestamp ordering triggers this heuristic. Clock changes, "
                        "restoration, application behavior, corruption or deliberate "
                        "modification may explain the values; intent is not established."
                    ),
                    mtime=r.mtime,
                    atime=r.atime,
                    ctime=r.ctime,
                    is_deleted=r.is_deleted,
                )
            )

        # Heuristic 2: epoch-zero mtime on non-empty file
        if r.mtime_s == 0 and r.i_size > 0:
            anomalies.append(
                AnomalyRecord(
                    nid=r.nid,
                    name=r.name,
                    anomaly_type="EPOCH_ZERO_MTIME",
                    description=(
                        f"mtime is 1970-01-01T00:00:00Z but file has {r.i_size} bytes. "
                        "The value triggers an epoch-zero heuristic. Legitimate timestamp "
                        "setting, restoration, incomplete metadata or deliberate "
                        "modification may explain it; this is not proof of tampering."
                    ),
                    mtime=r.mtime,
                    atime=r.atime,
                    ctime=r.ctime,
                    is_deleted=r.is_deleted,
                )
            )

        # Heuristic 3: all timestamps equal with zero nanoseconds on live file
        if (
            r.mtime_s > 0
            and r.mtime_s == r.atime_s == r.ctime_s
            and r.mtime_ns == 0
            and r.atime_ns == 0
            and r.ctime_ns == 0
            and r.is_deleted is False
        ):
            anomalies.append(
                AnomalyRecord(
                    nid=r.nid,
                    name=r.name,
                    anomaly_type="SYNC_ZERO_NSEC",
                    description=(
                        f"All three timestamps identical ({r.mtime}) with zero "
                        "nanosecond fields. Common timestamp-setting or restoration tools "
                        "can produce this pattern. It does not by itself establish "
                        "timestamp manipulation or intent."
                    ),
                    mtime=r.mtime,
                    atime=r.atime,
                    ctime=r.ctime,
                    is_deleted=r.is_deleted,
                )
            )

        # Heuristic 4: older access time; commonly affected by workload and mount policy
        if r.atime_s > 0 and r.mtime_s > 0 and r.atime_s < r.mtime_s - 1:
            anomalies.append(
                AnomalyRecord(
                    nid=r.nid,
                    name=r.name,
                    anomaly_type="ATIME_BEFORE_MTIME",
                    description=(
                        f"atime ({r.atime}) is before mtime ({r.mtime}). "
                        "This ordering can follow ordinary workloads or mount policies. "
                        "Clock changes, restoration or deliberate modification are "
                        "also possible; this heuristic does not establish tampering."
                    ),
                    mtime=r.mtime,
                    atime=r.atime,
                    ctime=r.ctime,
                    is_deleted=r.is_deleted,
                )
            )

    return anomalies


# ---------------------------------------------------------------------------
# Timeline builder
# ---------------------------------------------------------------------------


def build_timeline(
    img: F2FSImage,
    max_nat_blocks: int = 128,
    include_deleted: bool = True,
) -> TimelineReport:
    """
    Build M/A/C timeline events from inode records within the scan limits.

    Parameters
    ----------
    img : F2FSImage
        Opened F2FS image (read-only).
    max_nat_blocks : int
        NAT scan depth (128 = ~58k NIDs, sufficient for <3.5 GB images).
    include_deleted : bool
        Whether to include stale NAT/SIT candidates; deletion is not established.

    Returns
    -------
    TimelineReport
        Contains sorted timeline events + anomaly records.
    """
    records = recover_metadata(img, max_nat_blocks=max_nat_blocks, include_deleted=include_deleted)

    events: list[TimelineEvent] = []

    for r in records:
        # One event per timestamp type (M, A, C)
        for ts_s, ts_ns, ts_iso, etype in [
            (r.mtime_s, r.mtime_ns, r.mtime, "M"),
            (r.atime_s, r.atime_ns, r.atime, "A"),
            (r.ctime_s, r.ctime_ns, r.ctime, "C"),
        ]:
            if ts_s == 0:
                continue  # skip zero-epoch timestamps
            events.append(
                TimelineEvent(
                    timestamp_s=ts_s,
                    timestamp_ns=ts_ns,
                    timestamp_iso=ts_iso,
                    event_type=etype,
                    nid=r.nid,
                    file_type=r.file_type,
                    mode_str=r.mode_str,
                    uid=r.uid,
                    gid=r.gid,
                    i_size=r.i_size,
                    name=r.name or f"[nid:{r.nid}]",
                    pino=r.pino,
                    is_deleted=r.is_deleted,
                    anomaly=r.anomaly,
                )
            )

    # Sort chronologically
    events.sort(key=lambda e: (e.timestamp_s, e.timestamp_ns))

    anomalies = _detect_anomalies(records)

    active = sum(1 for r in records if r.is_deleted is False)
    deleted = sum(1 for r in records if r.is_deleted is True)
    unverified = sum(1 for r in records if r.is_deleted is None)

    return TimelineReport(
        image_path=str(img.path),
        image_sha256=img.sha256,
        total_inodes=len(records),
        active_inodes=active,
        deleted_inodes=deleted,
        anomaly_count=len(anomalies),
        earliest_event=events[0].timestamp_iso if events else None,
        latest_event=events[-1].timestamp_iso if events else None,
        unverified_inodes=unverified,
        events=events,
        anomalies=anomalies,
    )


# ---------------------------------------------------------------------------
# Exporters
# ---------------------------------------------------------------------------

CSV_HEADER = [
    "timestamp_iso",
    "event_type",
    "nid",
    "name",
    "file_type",
    "mode",
    "uid",
    "gid",
    "size_bytes",
    "parent_nid",
    "status",
    "anomaly",
]


def export_csv(report: TimelineReport, out: Path) -> None:
    """Write timeline to CSV (one row per M/A/C event, sorted chronologically)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        for ev in report.events:
            w.writerow(ev.csv_row())
    logger.info("Timeline CSV: %s (%d rows)", out, len(report.events))


def export_json(report: TimelineReport, out: Path) -> None:
    """Write full timeline report to JSON."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report.to_dict(), indent=2, default=str), encoding="utf-8")
    logger.info("Timeline JSON: %s", out)


def export_bodyfile(report: TimelineReport, out: Path) -> None:
    """
    Write TSK/mactime body file format (pipe-delimited).

    Compatible with: mactime -b bodyfile -d (TSK), log2timeline.
    Format: MD5|name|inode|mode_as_string|uid|gid|size|atime|mtime|ctime|crtime
    """
    out.parent.mkdir(parents=True, exist_ok=True)
    # Deduplicate — one line per inode with distinct atime|mtime|ctime columns
    inodes: dict[int, tuple[TimelineEvent, dict[str, int]]] = {}
    for ev in report.events:
        entry = inodes.get(ev.nid)
        if entry is None:
            entry = (ev, {"A": 0, "M": 0, "C": 0})
            inodes[ev.nid] = entry
        if ev.event_type in entry[1]:
            entry[1][ev.event_type] = ev.timestamp_s
    lines = [
        f"0|{ev.name}|{ev.nid}|{ev.mode_str}|{ev.uid}|{ev.gid}|"
        f"{ev.i_size}|{ts['A']}|{ts['M']}|{ts['C']}|0"
        for ev, ts in inodes.values()
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    logger.info("Body file: %s (%d inodes)", out, len(lines))


def export_anomalies_csv(report: TimelineReport, out: Path) -> None:
    """Write anomaly records to a separate CSV for investigator review."""
    if not report.anomalies:
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    header = ["nid", "name", "anomaly_type", "description", "mtime", "atime", "ctime", "is_deleted"]
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        for a in report.anomalies:
            w.writerow(a.to_dict())
    logger.info("Anomalies CSV: %s (%d records)", out, len(report.anomalies))
