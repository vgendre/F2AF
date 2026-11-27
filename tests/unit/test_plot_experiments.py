"""Unit tests for scripts.plot_experiments."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.plot_experiments import (
    classify_e2_cell,
    generate_figures,
    plot_e1_capacity,
    plot_e2_stability,
    plot_e3_detection,
    plot_e4_ablation,
)


def _sample_results(results_dir: Path) -> None:
    results_dir.mkdir(parents=True, exist_ok=True)
    e1 = {
        "experiment_id": "E1_capacity",
        "config": {"image_sizes_mb": [64]},
        "observations_by_technique_and_size": {
            "NAT Manipulation": {"64": {"capacity_bytes": 116504}},
            "Checkpoint Abuse": {"64": {"capacity_bytes": 4010}},
            "SIT Slack": {"64": {"capacity_bytes": 1664}},
            "Orphan Inode Misuse": {"64": {"capacity_bytes": 0}},
            "Node Page Slack": {"64": {"capacity_bytes": 3673.6}},
            "Segment Hiding": {"64": {"capacity_bytes": 73728}},
        },
    }
    for idx, val in enumerate([3500, 3847]):
        (results_dir / f"E1_capacity_NodePageSlack_64mb_{idx:03d}_fill100.json").write_text(
            json.dumps(
                {
                    "capacity_bytes": val,
                    "status": "ok",
                    "write_success": True,
                    "unplanned_changed_bytes": 0,
                    "restoration_verified": True,
                }
            ),
            encoding="utf-8",
        )
    (results_dir / "E1_capacity_consolidated.json").write_text(json.dumps(e1), encoding="utf-8")

    e2 = {
        "experiment_id": "E2_stability",
        "results": {
            "NAT Manipulation": {
                "fsck_f2fs": {"trials": 10, "full_recoveries": 10, "mean_recovery_rate": 1.0},
                "power_loss_sim": {"trials": 10, "full_recoveries": 10, "mean_recovery_rate": 1.0},
                "mount_umount": {"trials": 0, "event_status_counts": {"unavailable": 10}},
                "gc_trigger": {"trials": 0, "event_status_counts": {"unavailable": 10}},
            },
            "Node Page Slack": {
                "fsck_f2fs": {"trials": 0, "event_status_counts": {"failed": 10}},
                "power_loss_sim": {"trials": 0, "event_status_counts": {"failed": 10}},
                "mount_umount": {"trials": 0, "event_status_counts": {"unavailable": 10}},
                "gc_trigger": {"trials": 0, "event_status_counts": {"unavailable": 10}},
            },
            "Orphan Inode Misuse": {
                "fsck_f2fs": {"trials": 0, "event_status_counts": {"unavailable": 10}},
                "power_loss_sim": {"trials": 0, "event_status_counts": {"unavailable": 10}},
                "mount_umount": {"trials": 0, "event_status_counts": {"unavailable": 10}},
                "gc_trigger": {"trials": 0, "event_status_counts": {"unavailable": 10}},
            },
        },
        "observations": [
            {
                "technique_name": "Orphan Inode Misuse",
                "event": ev,
                "event_output": "SKIP: no applicable validated carrier for the probe",
            }
            for ev in ("fsck_f2fs", "power_loss_sim", "mount_umount", "gc_trigger")
        ],
    }
    (results_dir / "E2_stability_consolidated.json").write_text(json.dumps(e2), encoding="utf-8")

    e3 = {
        "experiment_id": "E3_detection",
        "case_records": [
            {"technique": "NAT Manipulation", "status": "scanned"},
            {"technique": "Segment Hiding", "status": "scanned"},
        ],
        "artifact_observations": [
            {
                "technique_name": "NAT Manipulation",
                "detector_name": "EntropyAnomalyDetector",
                "payload_type": "unencrypted",
                "scoring_scope": "targeted_carrier",
                "is_anomalous": True,
            },
            {
                "technique_name": "NAT Manipulation",
                "detector_name": "EntropyAnomalyDetector",
                "payload_type": "sparse",
                "scoring_scope": "targeted_carrier",
                "is_anomalous": False,
            },
        ],
        "boundary_cases": {
            "by_scenario": {
                "clean": {
                    "n_completed": 1,
                    "n_decisive_structural": 1,
                    "structural_anomaly_rate": 0.0,
                    "structural_anomaly_ci_lower": 0.0,
                    "structural_anomaly_ci_upper": 0.79,
                    "expected_structural_status": "consistent_within_scope",
                },
                "truncated_acquisition": {"n_completed": 1, "n_decisive_structural": 0},
            }
        },
    }
    (results_dir / "E3_detection_consolidated.json").write_text(json.dumps(e3), encoding="utf-8")

    e4 = {
        "experiment_id": "E4_ablation",
        "A4_1_encryption": {
            "unencrypted": {
                "NAT Manipulation": {"n": 2, "entropy_detection_rate": 0.0, "structural_detection_rate": 1.0}
            },
            "encrypted": {
                "NAT Manipulation": {"n": 2, "entropy_detection_rate": 1.0, "structural_detection_rate": 1.0}
            },
        },
        "A4_2_payload_size": {
            "NAT Manipulation": {
                "8": {"n_attempted": 2, "n_successful": 2, "observations": [{"status": "ok"}]},
                "4096": {"n_attempted": 2, "n_successful": 2, "observations": [{"status": "ok"}]},
            },
            "Orphan Inode Misuse": {
                "8": {"n_attempted": 2, "n_successful": 0, "observations": [{"status": "not_applicable"}]},
                "4096": {"n_attempted": 2, "n_successful": 0, "observations": [{"status": "not_applicable"}]},
            },
        },
    }
    (results_dir / "E4_ablation_consolidated.json").write_text(json.dumps(e4), encoding="utf-8")


def test_classify_e2_cell_separates_failure_inapplicable_and_unavailable():
    assert classify_e2_cell({"trials": 10, "full_recoveries": 10, "mean_recovery_rate": 1.0}, [])[0] == "recovered"
    assert classify_e2_cell(
        {"trials": 0, "event_status_counts": {"failed": 10}},
        [{"event_returncode": 8, "error": "fsck.f2fs returned 8"}],
    )[0] == "event_failed"
    assert classify_e2_cell(
        {"trials": 0, "event_status_counts": {"failed": 10}},
        [{"event_returncode": None, "error": "MountError: permission denied"}],
    )[0] == "unavailable"
    assert classify_e2_cell({"trials": 0, "event_status_counts": {"unavailable": 10}}, [])[0] == "unavailable"
    assert (
        classify_e2_cell(
            {"trials": 0, "event_status_counts": {"unavailable": 10}},
            [{"event_output": "SKIP: no applicable validated carrier"}],
        )[0]
        == "inapplicable"
    )


def test_plot_functions_render_outputs(tmp_path: Path):
    res = tmp_path / "results"
    out = tmp_path / "figs"
    _sample_results(res)

    written = generate_figures(res, out, figures="all", formats=("png",))
    assert len(written) == 4
    assert all(p.exists() and p.stat().st_size > 0 for p in written)
    assert (out / "fig_e1_capacity.png").exists()
    assert (out / "fig_e2_stability.png").exists()
    assert (out / "fig_e3_detection.png").exists()
    assert (out / "fig_e4_ablation.png").exists()
    assert plot_e1_capacity(res, out, ("pdf",))[0].exists()
    assert plot_e2_stability(res, out, ("svg",))[0].exists()
    assert plot_e3_detection(res, out, ("pdf",))[0].exists()
    assert plot_e4_ablation(res, out, ("png",))[0].exists()
