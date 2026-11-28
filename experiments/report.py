"""
experiments.report
==================
LaTeX summary table and CSV/Excel generator for F2AF.

Reads consolidated E1-E4 JSON outputs and generates:
  - table_summary.tex   (consolidated Table 6 matching the manuscript)
  - results/csv/*.csv   (via csv_exporter)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import numpy as np

logger = logging.getLogger(__name__)

TECHNIQUES_FULL = [
    "NAT Manipulation",
    "Checkpoint Abuse",
    "SIT Slack",
    "Node Page Slack",
    "Segment Hiding",
]
SUMMARY_LABELS = [
    "T1 NAT",
    "T2 Checkpoint",
    "T3 SIT",
    "T5 Inode-address",
    "T6 Segment",
]
DET_CLASSES = [
    "EntropyAnomalyDetector",
    "F2FSStructuralConsistencyDetector",
    "MarkovChainTransitionDetector",
]
EVENTS = ["fsck_f2fs", "mount_umount", "gc_trigger", "power_loss_sim"]


def _load(path: Path, combined_key: str = "") -> dict:
    """Load JSON; fall back to f2af_study_corpus_n10.json (.gz) or ALL_experiments_combined.json (.gz) if standalone missing."""
    if path.exists():
        try:
            if path.suffix == ".gz":
                import gzip
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    return json.load(f)
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            logger.warning("Malformed JSON in %s", path)
            return {}
    if combined_key:
        for candidate in [
            path.parent / "f2af_study_corpus_n10.json",
            path.parent / "f2af_study_corpus_n10.json.gz",
            path.parent / "ALL_experiments_combined.json",
            path.parent / "ALL_experiments_combined.json.gz",
        ]:
            if candidate.exists():
                try:
                    if candidate.suffix == ".gz":
                        import gzip
                        with gzip.open(candidate, "rt", encoding="utf-8") as f:
                            data = json.load(f)
                    else:
                        data = json.loads(candidate.read_text(encoding="utf-8"))
                    return data.get(combined_key, {})
                except (json.JSONDecodeError, OSError):
                    pass
    return {}


def capacity_samples(results_dir: Path, technique: str, size_mb: int, fallback: dict) -> list[float]:
    """Return one nominal-capacity observation per native image when available."""
    samples = []
    technique_slug = technique.replace(" ", "")
    for path in sorted(results_dir.glob(f"E1_capacity_{technique_slug}_{size_mb}mb_*_fill100.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            value = record.get("capacity_bytes")
            if value is not None and record.get("status") == "ok":
                samples.append(float(value))
        except (OSError, json.JSONDecodeError):
            continue
    if samples:
        return samples
    value = fallback.get("capacity_bytes")
    return [float(value)] if value is not None else []


def recovery_counts(cell: dict) -> tuple[int, int, int] | None:
    """Return (full_recoveries, trials, skip_count) for an E2 cell, or None."""
    if not cell or not cell.get("trials"):
        return None
    return cell["full_recoveries"], cell["trials"], cell.get("skip_count", 0)


def build_summary_table_tex(results_dir: Path) -> str:
    """Build consolidated LaTeX Table 6 directly from E1-E4 JSON outputs."""
    e1 = _load(results_dir / "E1_capacity_consolidated.json", "E1_capacity").get(
        "observations_by_technique_and_size", {}
    )
    e2 = _load(results_dir / "E2_stability_consolidated.json", "E2_stability").get("results", {})
    e3 = _load(results_dir / "E3_detection_consolidated.json", "E3_detection")
    e4_size = _load(results_dir / "E4_ablation_consolidated.json", "E4_ablation").get(
        "A4_2_payload_size", {}
    )

    case_records = e3.get("case_records", [])
    art_obs = e3.get("artifact_observations", [])
    summary_rows = []

    for i, tech in enumerate(TECHNIQUES_FULL):
        # E1 mean raw capacity
        samples = capacity_samples(results_dir, tech, 64, e1.get(tech, {}).get("64", {}))
        if not samples or float(np.mean(samples)) == 0.0:
            e1_str = "No eligible entry space"
        else:
            cap_mean = float(np.mean(samples))
            e1_str = f"{cap_mean:,.1f}" if cap_mean % 1 else f"{cap_mean:,.0f}"

        # E2 completed readback
        e2_rec = 0
        e2_comp = 0
        e2_has_failed = False
        e2_has_unavail = False
        for event in EVENTS:
            cell = e2.get(tech, {}).get(event, {})
            counts = recovery_counts(cell)
            if counts is not None:
                rec, comp, _ = counts
                e2_rec += rec
                e2_comp += comp
            else:
                statuses = cell.get("event_status_counts", {})
                if statuses.get("failed"):
                    e2_has_failed = True
                if statuses.get("unavailable"):
                    e2_has_unavail = True
        if e2_comp > 0:
            e2_str = f"{e2_rec}/{e2_comp}"
        elif e2_has_unavail and not e2_has_failed:
            e2_str = "Inapplicable"
        elif e2_has_failed:
            e2_str = "Not assessed"
        else:
            e2_str = "Inapplicable"

        # E3 eligible trials across all fill levels
        n_eligible = sum(
            1 for r in case_records
            if r.get("technique") == tech and r.get("status") == "scanned"
        )
        e3_str = str(n_eligible)

        # E4 largest tested payload size achieving full readback
        max_e4 = None
        for sz in ("8", "64", "512", "4096"):
            cell = e4_size.get(tech, {}).get(sz, {})
            n_att = int(cell.get("n_attempted", 0))
            n_ok = int(cell.get("n_successful", 0))
            if n_att > 0 and n_ok == n_att:
                max_e4 = int(sz)
        e4_str = f"{max_e4:,}" if max_e4 is not None else "Inapplicable"

        # D1-D3 alerts across all eligible E3 trials
        det_strs = []
        for det in DET_CLASSES:
            sub = [
                o for o in art_obs
                if o.get("technique_name") == tech
                and o.get("detector_name") == det
                and o.get("scoring_scope") == "targeted_carrier"
            ]
            if n_eligible == 0 or not sub:
                det_strs.append("Inapplicable")
                continue
            tp = sum(1 for o in sub if o.get("is_anomalous") is True)
            fn = sum(1 for o in sub if o.get("is_anomalous") is False)
            det_strs.append("Inconclusive" if tp + fn == 0 else f"{tp}/{tp + fn}")

        summary_rows.append([SUMMARY_LABELS[i], e1_str, e2_str, e3_str, e4_str, *det_strs])

    return (
        r"\begin{table*}[!t]\centering\small" + "\n"
        + r"\caption{Summary of evaluated F2FS hiding methods and their corresponding detection approaches.}" + "\n"
        + r"\label{tab:summary}" + "\n"
        + r"\setlength{\tabcolsep}{4.5pt}\renewcommand{\arraystretch}{1.15}" + "\n"
        + r"\begin{tabularx}{\textwidth}{@{}>{\raggedright\arraybackslash}p{2.4cm}ccccccc@{}}" + "\n"
        + r"\toprule" + "\n"
        + r" & \multicolumn{4}{c}{\textbf{Experimental outcomes (E1--E4)}} & \multicolumn{3}{c}{\textbf{Anomaly detection (D1--D3)}} \\" + "\n"
        + r"\cmidrule(lr){2-5}\cmidrule(l){6-8}" + "\n"
        + r"\textbf{Technique} & \textbf{Mean raw capacity} & \textbf{Completed readback} & \textbf{Eligible trials} & \textbf{Largest tested readback} & \textbf{Entropy alerts} & \textbf{Image-level alerts} & \textbf{Divergence alerts} \\" + "\n"
        + r" & \textbf{E1 (B)} & \textbf{E2} & \textbf{E3 ($n$)} & \textbf{E4 (B)} & \textbf{D1} & \textbf{D2} & \textbf{D3} \\\midrule" + "\n"
        + "\n".join(" & ".join(row) + r"\\" for row in summary_rows) + "\n"
        + r"\bottomrule\end{tabularx}" + "\n"
        + r"\par\smallskip{\footnotesize\raggedright E1 reports nominal mean raw capacity ($n=10$ 64~MiB images including 4-byte framing). E2 counts completed \texttt{fsck.f2fs} and truncation-proxy trials (10+10); T5 trials failed \texttt{fsck.f2fs} and remained unscored (\textit{Not assessed}). E3/D1--D3 aggregate all four requested fill levels ($25\%, 50\%, 75\%, 100\% \times 4\text{ payloads} \times 10\text{ seeds} = 160$). E4 reports largest tested readback size ($\{8, 64, 512, 4096\}$~B). T4 orphan-inode misuse had no active orphan area in the generated corpus and is omitted from the table.\par}" + "\n"
        + r"\end{table*}" + "\n"
    )


def generate_all(
    results_raw: Path,
    output_dir: Path,
    csv_dir: Path | None = None,
    consolidated_report_path: Path | None = None,
    generate_consolidated_report: bool = True,
) -> None:
    """Generate consolidated Table 6 (table_summary.tex) and optional CSV/Excel exports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "table_summary.tex").write_text(
        build_summary_table_tex(results_raw), encoding="utf-8"
    )
    logger.info("LaTeX table written to %s", output_dir / "table_summary.tex")

    if csv_dir is None:
        csv_dir = output_dir.parent.parent / "results" / "csv"
    try:
        from .csv_exporter import export_all as export_csv
        export_csv(results_raw, csv_dir)
    except Exception as e:
        logger.warning("CSV export skipped/failed (non-fatal): %s", e)

    if generate_consolidated_report:
        if consolidated_report_path is None:
            consolidated_report_path = (
                output_dir.parent.parent / "results" / "csv" / "f2af_consolidated_report.xlsx"
            )
        try:
            from .consolidated_report import export_excel_report
            report_path = export_excel_report(results_raw, consolidated_report_path)
            logger.info("Consolidated report written to %s", report_path)
        except Exception as e:
            logger.warning("Consolidated report skipped/failed (non-fatal): %s", e)


def main() -> None:
    import argparse

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    p = argparse.ArgumentParser(description="Generate f2af Table 6 LaTeX summary from raw JSON")
    p.add_argument("--results", default="results/reproduction_n10", help="Raw results directory")
    p.add_argument("--output", default="results/tables", help="LaTeX output directory")
    p.add_argument("--csv", default="results/csv", help="CSV output directory")
    args = p.parse_args()
    generate_all(Path(args.results), Path(args.output), Path(args.csv))


if __name__ == "__main__":
    main()
