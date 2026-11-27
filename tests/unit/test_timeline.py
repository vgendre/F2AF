"""
Unit tests for f2af.analysis.timeline
"""

from f2af.analysis.metadata_recovery import InodeRecord
from f2af.analysis.timeline import (
    TimelineEvent,
    _detect_anomalies,
    export_bodyfile,
    export_csv,
)


def _make_record(**kwargs):
    defaults = {
        "nid": 1,
        "blkaddr": 640,
        "i_mode": 0o100644,
        "mode_str": "-rw-r--r--",
        "file_type": "regular",
        "uid": 1000,
        "gid": 1000,
        "i_size": 1024,
        "i_blocks": 2,
        "i_links": 1,
        "i_flags": 0,
        "pino": 3,
        "name": "test.txt",
        "namelen": 8,
        "mtime_s": 1700000000,
        "mtime_ns": 0,
        "mtime": "2023-...",
        "atime_s": 1699999000,
        "atime_ns": 0,
        "atime": "2023-...",
        "ctime_s": 1700000010,
        "ctime_ns": 0,
        "ctime": "2023-...",
        "crtime": None,
        "is_deleted": False,
        "segment_valid": True,
        "anomaly": "",
    }
    defaults.update(kwargs)
    return InodeRecord(**defaults)


class TestAnomalyDetection:
    def test_mtime_gt_ctime_flagged(self):
        r = _make_record(mtime_s=1700000100, ctime_s=1700000000)
        anomalies = _detect_anomalies([r])
        types = [a.anomaly_type for a in anomalies]
        assert "TIMESTOMP_MTIME_GT_CTIME" in types

    def test_epoch_zero_mtime_flagged(self):
        r = _make_record(mtime_s=0, i_size=500, ctime_s=1700000000)
        anomalies = _detect_anomalies([r])
        types = [a.anomaly_type for a in anomalies]
        assert "EPOCH_ZERO_MTIME" in types

    def test_sync_zero_nsec_flagged(self):
        r = _make_record(
            mtime_s=1700000000,
            mtime_ns=0,
            atime_s=1700000000,
            atime_ns=0,
            ctime_s=1700000000,
            ctime_ns=0,
            is_deleted=False,
        )
        anomalies = _detect_anomalies([r])
        types = [a.anomaly_type for a in anomalies]
        assert "SYNC_ZERO_NSEC" in types

    def test_atime_before_mtime_flagged(self):
        r = _make_record(atime_s=1699900000, mtime_s=1700000000, ctime_s=1700000010)
        anomalies = _detect_anomalies([r])
        types = [a.anomaly_type for a in anomalies]
        assert "ATIME_BEFORE_MTIME" in types

    def test_normal_record_no_anomaly(self):
        r = _make_record(
            mtime_s=1700000000,
            mtime_ns=123456789,
            atime_s=1700000005,
            atime_ns=0,
            ctime_s=1700000010,
            ctime_ns=0,
        )
        anomalies = _detect_anomalies([r])
        assert anomalies == []

    def test_zero_timestamps_skipped(self):
        r = _make_record(mtime_s=0, ctime_s=0, atime_s=0, i_size=0)
        anomalies = _detect_anomalies([r])
        assert anomalies == []


class TestExporters:
    def test_export_csv_creates_file(self, tmp_path):
        from f2af.analysis.timeline import TimelineReport

        report = TimelineReport(
            image_path="/tmp/x.img",
            image_sha256="abc",
            total_inodes=1,
            active_inodes=1,
            deleted_inodes=0,
            anomaly_count=0,
            earliest_event="2023-...",
            latest_event="2023-...",
            events=[
                TimelineEvent(
                    timestamp_s=1700000000,
                    timestamp_ns=0,
                    timestamp_iso="2023-11-14T22:13:20.000000000Z",
                    event_type="M",
                    nid=5,
                    file_type="regular",
                    mode_str="-rw-r--r--",
                    uid=1000,
                    gid=1000,
                    i_size=1024,
                    name="test.txt",
                    pino=3,
                    is_deleted=False,
                    anomaly="",
                )
            ],
            anomalies=[],
        )
        p = tmp_path / "timeline.csv"
        export_csv(report, p)
        assert p.exists()
        lines = p.read_text().splitlines()
        assert len(lines) == 2  # header + 1 event

    def test_export_bodyfile_pipe_format(self, tmp_path):
        from f2af.analysis.timeline import TimelineReport

        report = TimelineReport(
            image_path="/tmp/x.img",
            image_sha256="abc",
            total_inodes=1,
            active_inodes=1,
            deleted_inodes=0,
            anomaly_count=0,
            earliest_event=None,
            latest_event=None,
            events=[
                TimelineEvent(
                    timestamp_s=1700000000,
                    timestamp_ns=0,
                    timestamp_iso="2023-...",
                    event_type="C",
                    nid=7,
                    file_type="directory",
                    mode_str="drwxr-xr-x",
                    uid=0,
                    gid=0,
                    i_size=0,
                    name="mydir",
                    pino=3,
                    is_deleted=False,
                    anomaly="",
                )
            ],
            anomalies=[],
        )
        p = tmp_path / "body.txt"
        export_bodyfile(report, p)
        content = p.read_text()
        assert "|mydir|7|" in content
        assert content.startswith("0|")

    def test_export_bodyfile_preserves_distinct_mac_timestamps(self, tmp_path):
        from f2af.analysis.timeline import TimelineReport

        common = {
            "timestamp_ns": 0,
            "timestamp_iso": "2023-...",
            "nid": 9,
            "file_type": "regular",
            "mode_str": "-rw-r--r--",
            "uid": 1000,
            "gid": 1000,
            "i_size": 512,
            "name": "notes.txt",
            "pino": 3,
            "is_deleted": False,
            "anomaly": "",
        }
        report = TimelineReport(
            image_path="/tmp/x.img",
            image_sha256="abc",
            total_inodes=1,
            active_inodes=1,
            deleted_inodes=0,
            anomaly_count=0,
            earliest_event=None,
            latest_event=None,
            events=[
                TimelineEvent(timestamp_s=1700000010, event_type="A", **common),
                TimelineEvent(timestamp_s=1700000020, event_type="M", **common),
                TimelineEvent(timestamp_s=1700000030, event_type="C", **common),
            ],
            anomalies=[],
        )
        p = tmp_path / "body_mac.txt"
        export_bodyfile(report, p)
        lines = p.read_text().splitlines()
        assert lines == ["0|notes.txt|9|-rw-r--r--|1000|1000|512|1700000010|1700000020|1700000030|0"]
