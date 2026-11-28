"""
experiments.consolidated_report
================================
Create a single-file consolidated Excel report from experiment outputs.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd


def _load_json(path: Path) -> dict:
    if not path.exists():
        if path.suffix != ".gz":
            gz_path = path.with_suffix(path.suffix + ".gz")
            if gz_path.exists():
                path = gz_path
            else:
                return {}
        else:
            return {}
    try:
        if path.suffix == ".gz":
            import gzip
            with gzip.open(path, "rt", encoding="utf-8") as f:
                return json.load(f)
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def _flatten_ablation(data: dict) -> list[dict]:
    rows: list[dict] = []
    for ablation_key, ablation_data in data.items():
        if not isinstance(ablation_data, dict):
            continue
        for variant, vals in ablation_data.items():
            if variant == "note" or not isinstance(vals, dict):
                continue
            rows.append({
                "ablation": ablation_key,
                "variant": variant,
                **{str(k): v for k, v in vals.items() if not isinstance(v, dict)},
            })
    return rows


def export_excel_report(results_raw: Path, out_path: Path) -> Path:
    """Export all major experiment outputs into one .xlsx workbook."""
    out_path.parent.mkdir(parents=True, exist_ok=True)

    e1 = _load_json(results_raw / "E1_capacity_consolidated.json")
    e2 = _load_json(results_raw / "E2_stability_consolidated.json")
    e3 = _load_json(results_raw / "E3_detection_consolidated.json")
    e4 = _load_json(results_raw / "E4_ablation_consolidated.json")
    all_combined = _load_json(results_raw / "f2af_study_corpus_n10.json") or _load_json(
        results_raw / "ALL_experiments_combined.json"
    )

    with pd.ExcelWriter(out_path, engine="openpyxl") as writer:
        meta_rows = [
            {"field": "source_dir", "value": str(results_raw.resolve())},
            {"field": "combined_json_present", "value": bool(all_combined)},
            {"field": "e1_present", "value": bool(e1)},
            {"field": "e2_present", "value": bool(e2)},
            {"field": "e3_present", "value": bool(e3)},
            {"field": "e4_present", "value": bool(e4)},
        ]
        pd.DataFrame(meta_rows).to_excel(writer, sheet_name="meta", index=False)

        e1_summary = pd.DataFrame(e1.get("summary", {})).T
        if not e1_summary.empty:
            e1_summary.to_excel(writer, sheet_name="E1_capacity_summary")

        cap_obs = e1.get("observations_by_technique_and_size", {})
        e1_rows = []
        for technique, sizes in cap_obs.items():
            for image_size_mb, cell in sizes.items():
                for trial, bytes_hidden in enumerate(cell.get("raw", [])):
                    e1_rows.append({
                        "technique": technique,
                        "image_size_mb": image_size_mb,
                        "trial": trial,
                        "bytes_hidden": bytes_hidden,
                    })
        pd.DataFrame(e1_rows).to_excel(writer, sheet_name="E1_capacity_obs", index=False)

        e2_rows = []
        for technique, events in (e2.get("results", {}) or {}).items():
            for event, vals in events.items():
                e2_rows.append({"technique": technique, "event": event, **vals})
        pd.DataFrame(e2_rows).to_excel(writer, sheet_name="E2_stability", index=False)

        e3_rows = []
        for detector, techs in (e3.get("detection_rates", {}) or {}).items():
            for technique, payloads in techs.items():
                for payload_type, vals in payloads.items():
                    if isinstance(vals, dict):
                        e3_rows.append({
                            "detector": detector,
                            "technique": technique,
                            "payload_type": payload_type,
                            **vals,
                        })
        pd.DataFrame(e3_rows).to_excel(writer, sheet_name="E3_detection", index=False)

        pd.DataFrame(_flatten_ablation(e4)).to_excel(writer, sheet_name="E4_ablation", index=False)

        if all_combined:
            pd.DataFrame([
                {
                    "dry_run": all_combined.get("dry_run"),
                    "storage_backend": all_combined.get("storage_backend"),
                    "pendrive_mountpoint": all_combined.get("pendrive_mountpoint"),
                    "total_elapsed_s": all_combined.get("total_elapsed_s"),
                }
            ]).to_excel(writer, sheet_name="run_overview", index=False)

    return out_path


def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description="Generate consolidated Excel report")
    p.add_argument("--results-dir", default="results/reproduction_n10", help="Raw results directory")
    p.add_argument("--output", default="results/csv/f2af_consolidated_report.xlsx", help="Consolidated report output path")
    args = p.parse_args()
    
    results_raw = Path(args.results_dir)
    out_path = Path(args.output)
    export_excel_report(results_raw, out_path)
    print(f"Consolidated Excel report written to {out_path}")


if __name__ == "__main__":
    main()
