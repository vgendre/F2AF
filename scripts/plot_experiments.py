#!/usr/bin/env python3
"""
scripts/plot_experiments.py
===========================
Generate publication-standard figures (PDF + PNG + SVG) from any F2AF E1-E4
experiment output directory.

Figures produced (all selectable individually or via `--figures all`):
  - fig_e1_capacity        : 2-panel E1 Log10 capacity + containment matrix
  - fig_e2_stability       : E2 (6x4) technique-by-event stability matrix
  - fig_e3_detection       : E3 (6x12) carrier-by-detector-by-payload heatmap
                             and boundary-control Wilson 95% CI forest plot
  - fig_e4_ablation        : E4 equal-length encryption comparison (A4.1) and
                             verified payload-size readback ladder (A4.2)
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np
from matplotlib.patches import FancyBboxPatch, Patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.report import capacity_samples

TECHNIQUES: list[tuple[str, str, bool]] = [
    # (full_name, short_label, is_structural_mutation)
    ("NAT Manipulation", "T1 NAT", False),
    ("Checkpoint Abuse", "T2 Checkpoint", True),
    ("SIT Slack", "T3 SIT", False),
    ("Orphan Inode Misuse", "T4 Orphan", False),
    ("Node Page Slack", "T5 Inode-addr", True),
    ("Segment Hiding", "T6 Segment", False),
]

EVENTS: list[tuple[str, str]] = [
    ("fsck_f2fs", "fsck.f2fs"),
    ("power_loss_sim", "Trunc. + fsck"),
    ("mount_umount", "Mount / umount"),
    ("gc_trigger", "GC trigger"),
]

DETECTORS: list[tuple[str, str]] = [
    ("EntropyAnomalyDetector", "D1 Entropy"),
    ("F2FSStructuralConsistencyDetector", "D2 Structural"),
    ("MarkovChainTransitionDetector", "D3 Byte-Pair JSD"),
]

PAYLOAD_CLASSES: list[tuple[str, str]] = [
    ("unencrypted", "Plain"),
    ("aes256gcm", "AES"),
    ("low_entropy_text", "ASCII"),
    ("sparse", "Sparse"),
]

BOUNDARY_LABELS: list[tuple[str, str]] = [
    ("clean", "Clean baseline"),
    ("benign_residual", "Benign residual"),
    ("coherent_timestamp", "Coherent mtime shift"),
    ("invalid_nanoseconds", "Invalid nanoseconds"),
    ("nat_owner_mismatch", "NAT owner mismatch"),
    ("sit_allocation_mismatch", "SIT alloc mismatch"),
    ("truncated_acquisition", "Truncated image"),
]

# Okabe-Ito colorblind-safe palette
PALETTE = {
    "blue": "#0072B2",
    "teal": "#009E73",
    "vermilion": "#D55E00",
    "orange": "#E69F00",
    "purple": "#CC79A7",
    "slate": "#64748B",
    "ink": "#1E293B",
    "grid": "#CBD5E1",
    "light_bg": "#F1F5F9",
}

E2_STATE_STYLES = {
    "recovered": {"fc": "#009E73", "ec": "#006B4E", "hatch": None, "fg": "white"},
    "partial": {"fc": "#E69F00", "ec": "#9A6700", "hatch": None, "fg": "#1E293B"},
    "lost": {"fc": "#D55E00", "ec": "#8F3D00", "hatch": None, "fg": "white"},
    "event_failed": {"fc": "#FDE6D8", "ec": "#C2410C", "hatch": "xxx", "fg": "#7C2D12"},
    "inapplicable": {"fc": "#F1F5F9", "ec": "#94A3B8", "hatch": "...", "fg": "#334155"},
    "unverified": {"fc": "#E2E8F0", "ec": "#64748B", "hatch": "///", "fg": "#1E293B"},
    "unavailable": {"fc": "#E2E8F0", "ec": "#64748B", "hatch": "///", "fg": "#1E293B"},
}

MIN_CRYPTO_FRAMED_BYTES = 48  # 44 B AES-256-GCM header/tag + 4 B length frame


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
            "font.size": 8.5,
            "axes.titlesize": 9.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 8.5,
            "axes.linewidth": 0.7,
            "axes.edgecolor": "#475569",
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.0,
            "legend.fontsize": 7.4,
            "pdf.fonttype": 42,
            "svg.fonttype": "none",
            "figure.dpi": 150,
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.06,
        }
    )


def _load_experiment_json(results_dir: Path, filename: str, combined_key: str) -> dict[str, Any]:
    path = results_dir / filename
    if path.exists():
        if path.suffix == ".gz":
            import gzip
            with gzip.open(path, "rt", encoding="utf-8") as f:
                return json.load(f)
        return json.loads(path.read_text(encoding="utf-8"))
    for candidate in [
        results_dir / "f2af_study_corpus_n10.json",
        results_dir / "f2af_study_corpus_n10.json.gz",
        results_dir / "ALL_experiments_combined.json",
        results_dir / "ALL_experiments_combined.json.gz",
    ]:
        if candidate.exists():
            if candidate.suffix == ".gz":
                import gzip
                with gzip.open(candidate, "rt", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            if combined_key in data and isinstance(data[combined_key], dict):
                return data[combined_key]
    raise FileNotFoundError(
        f"Missing {filename} (and {combined_key} in combined JSON) in {results_dir}"
    )


def _save_figure(fig: plt.Figure, out_dir: Path, stem: str, formats: tuple[str, ...]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for ext in formats:
        dest = out_dir / f"{stem}.{ext}"
        fig.savefig(str(dest))
        written.append(dest)
    plt.close(fig)
    return written


def _format_bytes(value: float) -> str:
    if value <= 0:
        return "0 B"
    if value >= 1024:
        kib = value / 1024.0
        val_str = f"{value:,.1f}" if value % 1 else f"{value:,.0f}"
        return f"{val_str} B ({kib:,.1f} KiB)"
    return f"{value:,.1f} B" if value % 1 else f"{value:,.0f} B"


def _collect_e1_rows(results_dir: Path, e1: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    obs_by_tech = e1.get("observations_by_technique_and_size", {})
    sizes = e1.get("config", {}).get("image_sizes_mb") or [64]
    primary_size = int(sizes[0])

    rows: list[dict[str, Any]] = []
    for tech_name, short_label, is_structural in TECHNIQUES:
        slug = tech_name.replace(" ", "")
        cell = obs_by_tech.get(tech_name, {}).get(str(primary_size), {})
        samples = capacity_samples(results_dir, tech_name, primary_size, cell)
        mean_cap = float(np.mean(samples)) if samples else float(cell.get("capacity_bytes") or 0.0)

        fill_trials = []
        for path in sorted(results_dir.glob(f"E1_capacity_{slug}_{primary_size}mb_*_fill*.json")):
            try:
                fill_trials.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue

        applicable_trials = [t for t in fill_trials if t.get("status") != "not_applicable"]
        readback_ok = sum(bool(t.get("write_success")) for t in applicable_trials)
        containment_ok = sum(
            t.get("unplanned_changed_bytes") == 0 for t in applicable_trials if t.get("unplanned_changed_bytes") is not None
        )
        restored_ok = sum(bool(t.get("restoration_verified")) for t in applicable_trials)

        rows.append(
            {
                "tech_name": tech_name,
                "label": short_label,
                "structural": is_structural,
                "samples": samples,
                "mean_cap": mean_cap,
                "n_trials": len(applicable_trials),
                "readback_ok": readback_ok,
                "containment_ok": containment_ok,
                "restored_ok": restored_ok,
            }
        )

    rows.sort(key=lambda r: (r["mean_cap"] > 0, r["mean_cap"]), reverse=True)
    return primary_size, rows


def classify_e2_cell(cell: dict[str, Any], cell_obs: list[dict[str, Any]]) -> tuple[str, str]:
    """Classify an E2 (technique, event) cell without conflating failures, skips, and survival."""
    trials = int(cell.get("trials") or 0)
    if trials > 0:
        mean_rr = cell.get("mean_recovery_rate")
        full = int(cell.get("full_recoveries") or 0)
        if mean_rr is not None and math.isclose(float(mean_rr), 1.0, abs_tol=1e-9) and full == trials:
            return "recovered", f"{full}/{trials}\n100%"
        if mean_rr is not None and float(mean_rr) > 0.0:
            return "partial", f"{full}/{trials}\n{float(mean_rr):.0%}"
        return "lost", f"0/{trials}\n0%"

    outputs = " ".join(str(o.get("event_output") or "") for o in cell_obs).lower()
    if "no applicable validated carrier" in outputs or "no applicable" in outputs:
        return "inapplicable", "N/A\n(0 B)"

    errors = " ".join(str(o.get("error") or "") for o in cell_obs).lower()
    if cell_obs and all(o.get("event_returncode") is None for o in cell_obs) and (
        "mount" in errors or "loop" in errors or "permission denied" in errors or "root" in errors
    ):
        return "unavailable", "Setup\nunavail."

    status_counts = cell.get("event_status_counts") or {}
    if status_counts.get("failed") or status_counts.get("timeout"):
        n_fail = int(status_counts.get("failed", 0)) + int(status_counts.get("timeout", 0))
        return "event_failed", f"Failed\n({n_fail} unscored)"
    if status_counts.get("unverified"):
        return "unverified", "Unverified\n(not scored)"
    return "unavailable", "Setup\nunavail."


def _draw_e1_capacity_panel(
    ax: plt.Axes,
    rows: list[dict[str, Any]],
    primary_size: int,
    title: str,
) -> None:
    y_pos = np.arange(len(rows))
    pos_caps = [r["mean_cap"] for r in rows if r["mean_cap"] > 0]
    xmax = max([900_000.0] + [c * 16.0 for c in pos_caps])
    xmin = 18.0

    ax.set_xscale("log")
    ax.set_xlim(xmin, xmax)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.axvline(
        MIN_CRYPTO_FRAMED_BYTES,
        color=PALETTE["vermilion"],
        linestyle="--",
        linewidth=1.1,
        zorder=2,
    )
    ax.text(
        MIN_CRYPTO_FRAMED_BYTES,
        -0.54,
        "48 B",
        color=PALETTE["vermilion"],
        fontsize=7.2,
        fontweight="bold",
        va="bottom",
        ha="center",
        clip_on=False,
        zorder=4,
    )

    for idx, row in enumerate(rows):
        cap = row["mean_cap"]
        color = PALETTE["orange"] if row["structural"] else PALETTE["blue"]
        marker = "D" if row["structural"] else "o"

        if cap <= 0:
            rect = FancyBboxPatch(
                (xmin * 1.12, idx - 0.28),
                xmax * 0.72 - xmin * 1.12,
                0.56,
                boxstyle="round,pad=0.02,rounding_size=0.06",
                facecolor="#F1F5F9",
                edgecolor="#94A3B8",
                linewidth=0.75,
                hatch="...",
                zorder=2,
            )
            ax.add_patch(rect)
            ax.text(
                math.sqrt(xmin * xmax * 0.65),
                idx,
                "0 B — Inapplicable (no active orphan blocks)",
                ha="center",
                va="center",
                fontsize=7.4,
                color=PALETTE["ink"],
                fontweight="bold",
                bbox={"boxstyle": "round,pad=0.14", "facecolor": "#F1F5F9", "edgecolor": "none"},
                zorder=4,
            )
            continue

        ax.plot([xmin, cap], [idx, idx], color=color, alpha=0.35, linewidth=4.2, solid_capstyle="butt", zorder=2)
        if len(row["samples"]) > 1:
            offsets = np.linspace(-0.13, 0.13, len(row["samples"]))
            ax.scatter(
                row["samples"],
                np.full(len(row["samples"]), idx) + offsets,
                s=18,
                color=color,
                alpha=0.55,
                edgecolors="white",
                linewidths=0.4,
                zorder=4,
            )
        ax.scatter(
            [cap],
            [idx],
            s=46,
            color=color,
            marker=marker,
            edgecolors="#0F172A",
            linewidths=0.7,
            zorder=5,
        )
        ax.text(
            cap * 1.24,
            idx,
            _format_bytes(cap),
            va="center",
            ha="left",
            fontsize=7.6,
            color=PALETTE["ink"],
            fontweight="bold",
        )

    ax.set_yticks(y_pos, [r["label"] for r in rows], fontweight="bold", color=PALETTE["ink"])
    ax.set_xlabel(f"Nominal raw capacity ({primary_size} MiB images, log10 bytes)", labelpad=5)
    ax.set_title(title, loc="left", pad=12, color=PALETTE["ink"])
    ax.xaxis.set_major_locator(mticker.LogLocator(base=10, numticks=6))
    ax.grid(axis="x", which="major", color=PALETTE["grid"], linewidth=0.55, zorder=0)
    ax.grid(axis="y", visible=False)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.tick_params(axis="y", length=0, pad=6)

    e1_handles = [
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["blue"], markeredgecolor="#0F172A", markersize=6.2, label="Slack reuse"),
        plt.Line2D([0], [0], marker="D", color="w", markerfacecolor=PALETTE["orange"], markeredgecolor="#0F172A", markersize=5.8, label="Structural mutation"),
        plt.Line2D([0], [0], color=PALETTE["vermilion"], linestyle="--", linewidth=1.1, label=f"Min AES-GCM ({MIN_CRYPTO_FRAMED_BYTES} B)"),
    ]
    ax.legend(handles=e1_handles, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, frameon=False, fontsize=7.1, handlelength=1.4, columnspacing=1.0)


def _draw_e2_matrix_panel(
    ax: plt.Axes,
    rows: list[dict[str, Any]],
    e2: dict[str, Any],
    show_yticklabels: bool,
    title: str,
) -> None:
    e2_results = e2.get("results", {})
    e2_obs = e2.get("observations", [])
    n_cols = len(EVENTS)
    ax.set_xlim(-0.5, n_cols - 0.5)
    ax.set_ylim(len(rows) - 0.5, -0.5)

    for r_idx, row in enumerate(rows):
        tech = row["tech_name"]
        for c_idx, (event_key, _) in enumerate(EVENTS):
            cell = e2_results.get(tech, {}).get(event_key, {})
            cell_obs = [
                o for o in e2_obs if o.get("technique_name") == tech and o.get("event") == event_key
            ]
            state, text = classify_e2_cell(cell, cell_obs)
            st = E2_STATE_STYLES[state]
            tile = FancyBboxPatch(
                (c_idx - 0.44, r_idx - 0.37),
                0.88,
                0.74,
                boxstyle="round,pad=0.01,rounding_size=0.06",
                facecolor=st["fc"],
                edgecolor=st["ec"],
                linewidth=0.9,
                hatch=st["hatch"],
                zorder=2,
            )
            ax.add_patch(tile)
            ax.text(
                c_idx,
                r_idx,
                text,
                ha="center",
                va="center",
                fontsize=7.2,
                fontweight="bold",
                color=st["fg"],
                bbox={"boxstyle": "round,pad=0.12", "facecolor": st["fc"], "edgecolor": "none", "alpha": 0.92}
                if st["hatch"]
                else None,
                zorder=4,
            )

    ax.axvline(1.5, color="#475569", linestyle="--", linewidth=1.0, zorder=3)
    ax.text(0.5, -0.62, "Executed probes", ha="center", va="bottom", fontsize=7.3, color="#475569", fontweight="bold")
    ax.text(2.5, -0.62, "Host-capability probes", ha="center", va="bottom", fontsize=7.3, color="#475569", fontweight="bold")

    ax.set_xticks(range(n_cols), [lbl for _, lbl in EVENTS], fontweight="bold", color=PALETTE["ink"])
    if show_yticklabels:
        ax.set_yticks(np.arange(len(rows)), [r["label"] for r in rows], fontweight="bold", color=PALETTE["ink"])
    else:
        ax.set_yticks(np.arange(len(rows)), [])
    ax.tick_params(axis="both", length=0, pad=6)
    ax.set_title(title, loc="left", pad=22, color=PALETTE["ink"])
    for side in ("top", "right", "bottom", "left"):
        ax.spines[side].set_visible(False)

    e2_handles = [
        Patch(facecolor="#009E73", edgecolor="#006B4E", label="100% recovered"),
        Patch(facecolor="#FDE6D8", edgecolor="#C2410C", hatch="xxx", label="Event/fsck failed"),
        Patch(facecolor="#F1F5F9", edgecolor="#94A3B8", hatch="...", label="Carrier N/A"),
        Patch(facecolor="#E2E8F0", edgecolor="#64748B", hatch="///", label="Setup unavailable"),
    ]
    ax.legend(
        handles=e2_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.11),
        ncol=2,
        frameon=False,
        fontsize=7.2,
        handlelength=1.4,
        columnspacing=1.2,
    )


def plot_e1_capacity(
    results_dir: Path,
    out_dir: Path,
    formats: tuple[str, ...] = ("pdf", "png", "svg"),
) -> list[Path]:
    """Standalone Option 1: E1 capacity (log10) + operational containment matrix."""
    _configure_style()
    e1 = _load_experiment_json(results_dir, "E1_capacity_consolidated.json", "E1_capacity")
    primary_size, rows = _collect_e1_rows(results_dir, e1)

    fig, (ax_cap, ax_mat) = plt.subplots(
        1,
        2,
        figsize=(10.2, 3.85),
        gridspec_kw={"width_ratios": [1.35, 1.0], "wspace": 0.10},
    )
    fig.patch.set_facecolor("white")

    _draw_e1_capacity_panel(ax_cap, rows, primary_size, "(a) E1: Carrier Capacity & Seed Spread")

    cols = ["Readback OK", "0 B Unplanned", "SHA-256 Clear"]
    ax_mat.set_xlim(-0.5, len(cols) - 0.5)
    ax_mat.set_ylim(len(rows) - 0.5, -0.5)
    for r_idx, row in enumerate(rows):
        n_tr = row["n_trials"]
        if row["mean_cap"] <= 0 or n_tr == 0:
            for c_idx in range(len(cols)):
                tile = FancyBboxPatch(
                    (c_idx - 0.43, r_idx - 0.34),
                    0.86,
                    0.68,
                    boxstyle="round,pad=0.01,rounding_size=0.05",
                    facecolor="#F1F5F9",
                    edgecolor="#94A3B8",
                    linewidth=0.8,
                    hatch="..." if row["mean_cap"] <= 0 else "///",
                    zorder=2,
                )
                ax_mat.add_patch(tile)
                lbl = "N/A" if row["mean_cap"] <= 0 else "Unrec."
                ax_mat.text(
                    c_idx,
                    r_idx,
                    lbl,
                    ha="center",
                    va="center",
                    fontsize=7.2,
                    fontweight="bold",
                    color="#334155",
                    bbox={"boxstyle": "round,pad=0.1", "facecolor": "#F1F5F9", "edgecolor": "none"},
                    zorder=4,
                )
            continue

        vals = [row["readback_ok"], row["containment_ok"], row["restored_ok"]]
        for c_idx, ok_count in enumerate(vals):
            all_ok = ok_count == n_tr
            fc, ec, fg = ("#009E73", "#006B4E", "white") if all_ok else ("#E69F00", "#9A6700", "#1E293B")
            tile = FancyBboxPatch(
                (c_idx - 0.43, r_idx - 0.34),
                0.86,
                0.68,
                boxstyle="round,pad=0.01,rounding_size=0.05",
                facecolor=fc,
                edgecolor=ec,
                linewidth=0.8,
                zorder=2,
            )
            ax_mat.add_patch(tile)
            ax_mat.text(
                c_idx,
                r_idx,
                f"{ok_count}/{n_tr}",
                ha="center",
                va="center",
                fontsize=7.4,
                fontweight="bold",
                color=fg,
                zorder=4,
            )

    ax_mat.set_xticks(range(len(cols)), cols, fontweight="bold", color=PALETTE["ink"])
    ax_mat.set_yticks(np.arange(len(rows)), [])
    ax_mat.tick_params(axis="both", length=0, pad=6)
    ax_mat.set_title("(b) Containment & Clear Verification (25–100% fill)", loc="left", pad=12, color=PALETTE["ink"])
    for side in ("top", "right", "bottom", "left"):
        ax_mat.spines[side].set_visible(False)

    mat_handles = [
        Patch(facecolor="#009E73", edgecolor="#006B4E", label="All fill trials verified"),
        Patch(facecolor="#F1F5F9", edgecolor="#94A3B8", hatch="...", label="Carrier inapplicable (0 B)"),
    ]
    ax_mat.legend(handles=mat_handles, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False, fontsize=7.2)

    return _save_figure(fig, out_dir, "fig_e1_capacity", formats)


def plot_e2_stability(
    results_dir: Path,
    out_dir: Path,
    formats: tuple[str, ...] = ("pdf", "png", "svg"),
) -> list[Path]:
    """Option 2: E2 (6x4) technique-by-event stability outcome matrix."""
    _configure_style()
    e1 = _load_experiment_json(results_dir, "E1_capacity_consolidated.json", "E1_capacity")
    e2 = _load_experiment_json(results_dir, "E2_stability_consolidated.json", "E2_stability")
    _, rows = _collect_e1_rows(results_dir, e1)

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    fig.patch.set_facecolor("white")
    _draw_e2_matrix_panel(ax, rows, e2, show_yticklabels=True, title="E2: Carrier Stability & Event Outcomes")
    return _save_figure(fig, out_dir, "fig_e2_stability", formats)


def plot_e3_detection(
    results_dir: Path,
    out_dir: Path,
    formats: tuple[str, ...] = ("pdf", "png", "svg"),
) -> list[Path]:
    """Option 4: E3 multi-detector coverage heatmap + boundary-control forest plot."""
    _configure_style()
    e3 = _load_experiment_json(results_dir, "E3_detection_consolidated.json", "E3_detection")
    art_obs = e3.get("artifact_observations", [])
    case_records = e3.get("case_records", [])
    boundaries = e3.get("boundary_cases", {}).get("by_scenario", {})

    fig, (ax_hm, ax_bd) = plt.subplots(
        1,
        2,
        figsize=(12.4, 4.4),
        gridspec_kw={"width_ratios": [1.55, 1.0], "wspace": 0.36},
    )
    fig.patch.set_facecolor("white")

    n_rows = len(TECHNIQUES)
    n_cols = len(DETECTORS) * len(PAYLOAD_CLASSES)
    ax_hm.set_xlim(-0.5, n_cols - 0.5)
    ax_hm.set_ylim(n_rows - 0.5, -0.5)

    applicable_techs = {r.get("technique") for r in case_records if r.get("status") == "scanned"}

    for r_idx, (tech_name, _, _) in enumerate(TECHNIQUES):
        for d_idx, (det_name, _) in enumerate(DETECTORS):
            for p_idx, (payload_key, _) in enumerate(PAYLOAD_CLASSES):
                col = d_idx * len(PAYLOAD_CLASSES) + p_idx
                sub = [
                    o
                    for o in art_obs
                    if o.get("technique_name") == tech_name
                    and o.get("detector_name") == det_name
                    and o.get("payload_type") == payload_key
                    and o.get("scoring_scope") == "targeted_carrier"
                ]
                tp = sum(1 for o in sub if o.get("is_anomalous") is True)
                fn = sum(1 for o in sub if o.get("is_anomalous") is False)
                n_dec = tp + fn

                if case_records and tech_name not in applicable_techs:
                    fc, ec, hatch, fg, txt = "#F1F5F9", "#94A3B8", "...", "#334155", "N/A"
                elif n_dec == 0:
                    fc, ec, hatch, fg, txt = "#E2E8F0", "#64748B", "///", "#334155", "Inc."
                else:
                    rate = tp / n_dec
                    if rate >= 0.99:
                        fc, ec, fg = "#0072B2", "#004C78", "white"
                    elif rate >= 0.5:
                        fc, ec, fg = "#56B4E9", "#0072B2", "#0F172A"
                    elif rate > 0.0:
                        fc, ec, fg = "#E69F00", "#9A6700", "#0F172A"
                    else:
                        fc, ec, fg = "#FDE6D8", "#C2410C", "#7C2D12"
                    hatch = None
                    txt = f"{tp}/{n_dec}"

                tile = FancyBboxPatch(
                    (col - 0.45, r_idx - 0.39),
                    0.90,
                    0.78,
                    boxstyle="round,pad=0.01,rounding_size=0.05",
                    facecolor=fc,
                    edgecolor=ec,
                    linewidth=0.75,
                    hatch=hatch,
                    zorder=2,
                )
                ax_hm.add_patch(tile)
                ax_hm.text(
                    col,
                    r_idx,
                    txt,
                    ha="center",
                    va="center",
                    fontsize=6.8,
                    fontweight="bold",
                    color=fg,
                    bbox={"boxstyle": "round,pad=0.08", "facecolor": fc, "edgecolor": "none", "alpha": 0.9}
                    if hatch
                    else None,
                    zorder=4,
                )

    for split in (3.5, 7.5):
        ax_hm.axvline(split, color="#334155", linewidth=1.1, zorder=3)
    for d_idx, (_, det_short) in enumerate(DETECTORS):
        center = d_idx * len(PAYLOAD_CLASSES) + 1.5
        ax_hm.text(center, -0.62, det_short, ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=PALETTE["ink"])

    x_labels = [lbl for _, lbl in PAYLOAD_CLASSES] * len(DETECTORS)
    ax_hm.set_xticks(range(n_cols), x_labels, fontsize=7.0, rotation=30, ha="right", color=PALETTE["ink"])
    ax_hm.set_yticks(range(n_rows), [lbl for _, lbl, _ in TECHNIQUES], fontweight="bold", color=PALETTE["ink"])
    ax_hm.tick_params(axis="both", length=0, pad=4)
    ax_hm.set_title("(a) E3: Targeted Carrier Alerts (TP / Applicable)", loc="left", pad=20, color=PALETTE["ink"])
    for side in ("top", "right", "bottom", "left"):
        ax_hm.spines[side].set_visible(False)

    e3_handles = [
        Patch(facecolor="#0072B2", edgecolor="#004C78", label="100% detected"),
        Patch(facecolor="#FDE6D8", edgecolor="#C2410C", label="0% detected (missed)"),
        Patch(facecolor="#E2E8F0", edgecolor="#64748B", hatch="///", label="Inconclusive (unbaselined)"),
        Patch(facecolor="#F1F5F9", edgecolor="#94A3B8", hatch="...", label="Carrier N/A"),
    ]
    ax_hm.legend(handles=e3_handles, loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=2, frameon=False, fontsize=7.2)

    ax_bd.set_xlim(-0.08, 1.12)
    ax_bd.set_ylim(len(BOUNDARY_LABELS) - 0.5, -0.5)
    for b_idx, (key, _) in enumerate(BOUNDARY_LABELS):
        info = boundaries.get(key, {})
        rate = info.get("structural_anomaly_rate")
        ci_lo = info.get("structural_anomaly_ci_lower")
        ci_hi = info.get("structural_anomaly_ci_upper")
        n_dec = int(info.get("n_decisive_structural") or 0)
        n_comp = int(info.get("n_completed") or 0)

        if key == "truncated_acquisition" or rate is None:
            rect = FancyBboxPatch(
                (0.0, b_idx - 0.25),
                1.0,
                0.50,
                boxstyle="round,pad=0.01,rounding_size=0.05",
                facecolor="#E2E8F0",
                edgecolor="#64748B",
                linewidth=0.75,
                hatch="///",
                zorder=2,
            )
            ax_bd.add_patch(rect)
            msg = f"INCONCLUSIVE ({n_comp})" if key == "truncated_acquisition" and n_comp else "Unavailable"
            ax_bd.text(
                0.5,
                b_idx,
                msg,
                ha="center",
                va="center",
                fontsize=7.2,
                fontweight="bold",
                color="#334155",
                bbox={"boxstyle": "round,pad=0.1", "facecolor": "#E2E8F0", "edgecolor": "none"},
                zorder=4,
            )
            continue

        lo_err = max(0.0, float(rate) - float(ci_lo)) if ci_lo is not None else 0.0
        hi_err = max(0.0, float(ci_hi) - float(rate)) if ci_hi is not None else 0.0
        color = PALETTE["vermilion"] if info.get("expected_structural_status") == "inconsistent" else PALETTE["teal"]
        ax_bd.errorbar(
            float(rate),
            b_idx,
            xerr=[[lo_err], [hi_err]],
            fmt="o",
            color=color,
            ecolor=color,
            capsize=3.5,
            markersize=6,
            linewidth=1.3,
            zorder=4,
        )
        suffix = f" ({float(rate):.0%}, n={n_dec})"
        ha = "left" if float(rate) < 0.7 else "right"
        xpos = min(1.06, float(rate) + 0.06) if ha == "left" else max(0.0, float(rate) - 0.06)
        ax_bd.text(xpos, b_idx - 0.22, suffix.strip(), ha=ha, va="center", fontsize=7.0, color=PALETTE["ink"])

    ax_bd.set_yticks(range(len(BOUNDARY_LABELS)), [lbl for _, lbl in BOUNDARY_LABELS], color=PALETTE["ink"])
    ax_bd.set_xlabel("Structural anomaly rate (95% Wilson CI)")
    ax_bd.set_title("(b) Boundary & Identifiability Controls", loc="left", pad=12, color=PALETTE["ink"])
    ax_bd.grid(axis="x", color=PALETTE["grid"], linewidth=0.55)
    ax_bd.spines["top"].set_visible(False)
    ax_bd.spines["right"].set_visible(False)
    ax_bd.tick_params(axis="y", length=0, pad=5)

    return _save_figure(fig, out_dir, "fig_e3_detection", formats)


def plot_e4_ablation(
    results_dir: Path,
    out_dir: Path,
    formats: tuple[str, ...] = ("pdf", "png", "svg"),
) -> list[Path]:
    """Option 5: E4 equal-length encryption comparison + verified payload-size ladder."""
    _configure_style()
    e4 = _load_experiment_json(results_dir, "E4_ablation_consolidated.json", "E4_ablation")
    a41 = e4.get("A4_1_encryption", {})
    a42 = e4.get("A4_2_payload_size", {})

    fig, (ax_enc, ax_sz) = plt.subplots(
        1,
        2,
        figsize=(10.6, 3.9),
        gridspec_kw={"width_ratios": [1.1, 1.0], "wspace": 0.25},
    )
    fig.patch.set_facecolor("white")

    y = np.arange(len(TECHNIQUES))
    ax_enc.set_xlim(-0.08, 1.08)
    ax_enc.set_ylim(len(TECHNIQUES) - 0.5, -0.5)

    for idx, (tech, _, _) in enumerate(TECHNIQUES):
        unenc = a41.get("unencrypted", {}).get(tech, {})
        enc = a41.get("encrypted", {}).get(tech, {})
        if idx % 2 == 1:
            ax_enc.axhspan(idx - 0.45, idx + 0.45, color="#F8FAFC", zorder=0)
        if not unenc.get("n") and not enc.get("n"):
            ax_enc.text(0.5, idx, "N/A (insufficient capacity)", ha="center", va="center", fontsize=7.4, color="#475569")
            continue
        u_ent = unenc.get("entropy_detection_rate")
        e_ent = enc.get("entropy_detection_rate")
        e_str = enc.get("structural_detection_rate")
        if u_ent is not None and e_ent is not None:
            ax_enc.plot([u_ent, e_ent], [idx - 0.19, idx], color="#94A3B8", linewidth=1.1, zorder=2)
        if u_ent is not None:
            ax_enc.scatter([u_ent], [idx - 0.19], color=PALETTE["blue"], marker="o", s=38, edgecolors="#0F172A", linewidths=0.5, zorder=4)
        if e_ent is not None:
            ax_enc.scatter([e_ent], [idx], color=PALETTE["vermilion"], marker="s", s=36, edgecolors="#0F172A", linewidths=0.5, zorder=5)
        if e_str is not None:
            ax_enc.scatter([e_str], [idx + 0.19], color=PALETTE["teal"], marker="^", s=40, edgecolors="#0F172A", linewidths=0.5, zorder=4)

    ax_enc.set_yticks(y, [lbl for _, lbl, _ in TECHNIQUES], fontweight="bold", color=PALETTE["ink"])
    ax_enc.set_xlabel("Scan-level alert rate (equal byte length)")
    ax_enc.set_title("(a) E4 A4.1: Repeated ASCII vs. AES-GCM", loc="left", pad=10, color=PALETTE["ink"])
    ax_enc.grid(axis="x", color=PALETTE["grid"], linewidth=0.55)
    ax_enc.spines["top"].set_visible(False)
    ax_enc.spines["right"].set_visible(False)
    ax_enc.tick_params(axis="y", length=0, pad=5)

    enc_handles = [
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["blue"], markersize=6, label="D1 Entropy (ASCII)"),
        plt.Line2D([0], [0], marker="s", color="w", markerfacecolor=PALETTE["vermilion"], markersize=5.8, label="D1 Entropy (AES-GCM)"),
        plt.Line2D([0], [0], marker="^", color="w", markerfacecolor=PALETTE["teal"], markersize=6.2, label="D2 Structural (AES-GCM)"),
    ]
    ax_enc.legend(handles=enc_handles, loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=2, frameon=False, fontsize=7.1)

    sample_tech = next((t for t, _, _ in TECHNIQUES if a42.get(t)), None)
    size_keys = (
        sorted((k for k in a42.get(sample_tech, {}).keys() if k.isdigit()), key=int)
        if sample_tech
        else ["8", "64", "512", "4096"]
    )

    ax_sz.set_xlim(-0.5, len(size_keys) - 0.5)
    ax_sz.set_ylim(len(TECHNIQUES) - 0.5, -0.5)

    for r_idx, (tech, _, _) in enumerate(TECHNIQUES):
        for c_idx, sz in enumerate(size_keys):
            cell = a42.get(tech, {}).get(sz, {})
            n_att = int(cell.get("n_attempted") or 0)
            n_ok = int(cell.get("n_successful") or 0)
            obs = cell.get("observations", [])
            statuses = {o.get("status") for o in obs}
            if n_att and n_ok == n_att:
                fc, ec, hatch, fg, txt = "#009E73", "#006B4E", None, "white", f"{n_ok}/{n_att}"
            elif "not_applicable" in statuses and n_ok == 0:
                fc, ec, hatch, fg, txt = "#F1F5F9", "#94A3B8", "...", "#334155", "N/A"
            elif "insufficient_capacity" in statuses and n_ok == 0:
                fc, ec, hatch, fg, txt = "#E2E8F0", "#64748B", "///", "#334155", "Over\ncap."
            else:
                fc, ec, hatch, fg, txt = "#E69F00", "#9A6700", None, "#1E293B", f"{n_ok}/{n_att}"

            tile = FancyBboxPatch(
                (c_idx - 0.42, r_idx - 0.36),
                0.84,
                0.72,
                boxstyle="round,pad=0.01,rounding_size=0.05",
                facecolor=fc,
                edgecolor=ec,
                linewidth=0.8,
                hatch=hatch,
                zorder=2,
            )
            ax_sz.add_patch(tile)
            ax_sz.text(
                c_idx,
                r_idx,
                txt,
                ha="center",
                va="center",
                fontsize=7.2,
                fontweight="bold",
                color=fg,
                bbox={"boxstyle": "round,pad=0.08", "facecolor": fc, "edgecolor": "none", "alpha": 0.9}
                if hatch
                else None,
                zorder=4,
            )

    ax_sz.set_xticks(range(len(size_keys)), [f"{int(s):,} B" for s in size_keys], fontweight="bold", color=PALETTE["ink"])
    ax_sz.set_yticks(y, [])
    ax_sz.tick_params(axis="both", length=0, pad=5)
    ax_sz.set_title("(b) E4 A4.2: Verified Readback Size Ladder", loc="left", pad=10, color=PALETTE["ink"])
    for side in ("top", "right", "bottom", "left"):
        ax_sz.spines[side].set_visible(False)

    sz_handles = [
        Patch(facecolor="#009E73", edgecolor="#006B4E", label="Full readback"),
        Patch(facecolor="#E2E8F0", edgecolor="#64748B", hatch="///", label="Exceeds capacity"),
        Patch(facecolor="#F1F5F9", edgecolor="#94A3B8", hatch="...", label="Carrier N/A"),
    ]
    ax_sz.legend(handles=sz_handles, loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=3, frameon=False, fontsize=7.1)

    return _save_figure(fig, out_dir, "fig_e4_ablation", formats)


def generate_figures(
    results_dir: Path,
    out_dir: Path,
    figures: str = "all",
    formats: tuple[str, ...] = ("pdf", "png", "svg"),
) -> list[Path]:
    """Generate requested figures from results_dir."""
    written: list[Path] = []
    selected = {"e1", "e2", "e3", "e4"} if figures == "all" else {figures}

    if "e1" in selected:
        written.extend(plot_e1_capacity(results_dir, out_dir, formats))
    if "e2" in selected:
        written.extend(plot_e2_stability(results_dir, out_dir, formats))
    if "e3" in selected:
        written.extend(plot_e3_detection(results_dir, out_dir, formats))
    if "e4" in selected:
        written.extend(plot_e4_ablation(results_dir, out_dir, formats))
    return written


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate publication-standard F2AF figures from experiment JSON outputs."
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results/reproduction_n10"),
        help="Directory containing E1-E4 consolidated JSON files",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Destination directory for rendered figures (default: <results-dir>/figures)",
    )
    parser.add_argument(
        "--figures",
        choices=("all", "e1", "e2", "e3", "e4"),
        default="all",
        help="Subset of figures to generate",
    )
    parser.add_argument(
        "--formats",
        default="pdf,png,svg",
        help="Comma-separated output formats (e.g. pdf,png,svg)",
    )
    args = parser.parse_args()

    out_dir = args.out_dir or (args.results_dir / "figures")
    formats = tuple(fmt.strip() for fmt in args.formats.split(",") if fmt.strip())
    written = generate_figures(args.results_dir, out_dir, figures=args.figures, formats=formats)
    for path in written:
        print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
