"""JSON is authoritative; CSV and escaped, self-contained HTML aid inspection."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation avoids overwriting evidence, previous results, or symlinks.
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=True, allow_nan=False)
        f.write("\n")


def cell(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, sort_keys=True, ensure_ascii=True)
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def csv_file(path, rows, columns):
    with Path(path).open("x", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: cell(row.get(k)) for k in columns})


def report_html(report):
    def e(value):
        return html.escape(str(value), quote=True)

    rows = "".join(
        "<tr>"
        + "".join(
            "<td>" + e(rec.get(col, "")) + "</td>"
            for col in ("nid", "file_type", "size_bytes", "recovery_name_hint", "assessment")
        )
        + "</tr>"
        for rec in report["records"]
    )
    issues = "".join(
        "<tr>" + "".join("<td>" + e(item.get(col, "")) + "</td>" for col in ("severity", "code", "message")) + "</tr>"
        for item in report["issues"]
    )
    if not issues:
        issues = '<tr><td colspan="3">No contradictions observed in the implemented checks.</td></tr>'
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>F2AF examination</title><style>body{font:16px system-ui,sans-serif;max-width:1150px;margin:35px auto;padding:0 22px;color:#142638;background:#f6f8fa}h1{font-size:30px}table{border-collapse:collapse;width:100%;background:white;margin:20px 0}th,td{padding:10px;border:1px solid #ccd5dd;text-align:left;overflow-wrap:anywhere}th{background:#e5edf5}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:18px}code{overflow-wrap:anywhere}.status{font-size:22px;font-weight:650}small{color:#41566b}</style><h1>F2AF metadata examination</h1><p class="status">'
        + e(report["status"])
        + "</p><p>"
        + e(report["interpretation"])
        + "</p><p>Image: "
        + e(report["image"]["path"])
        + "<br>SHA-256: <code>"
        + e(report["image"].get("sha256_before", "unavailable"))
        + "</code><br>Input unchanged: "
        + e(report["image"].get("unchanged", "unavailable"))
        + "</p><h2>Coverage</h2><pre>"
        + e(json.dumps(report["coverage"], indent=2))
        + "</pre><h2>Findings</h2><table><tr><th>Assessment</th><th>Rule</th><th>Explanation</th></tr>"
        + issues
        + "</table><h2>Allocated inode metadata</h2><p>Recovery-name hints are not reconstructed current paths. Exact timestamp components, assertions and byte offsets are in report.json.</p><table><tr><th>NID</th><th>Type</th><th>Bytes</th><th>Name hint</th><th>Assessment</th></tr>"
        + rows
        + "</table><h2>Evidence dependencies</h2><p>"
        + e(report["dependency_note"])
        + "</p><small>F2AF "
        + e(report["software_version"])
        + " | "
        + e(report["generated_utc"])
        + " | "
        + e(report["elapsed_seconds"])
        + " seconds</small></html>"
    )


def write_report(directory, report):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    write_json(directory / "report.json", report)
    records = []
    for rec in report["records"]:
        row = dict(rec)
        for name, t in rec["timestamps"].items():
            row[name + "_utc"] = t["iso_utc"] if t else None
            row[name + "_seconds"] = t["seconds"] if t else None
            row[name + "_nanoseconds"] = t["nanoseconds"] if t else None
        records.append(row)
    columns = [
        "nid",
        "block",
        "file_type",
        "mode_text",
        "uid",
        "gid",
        "links",
        "size_bytes",
        "blocks_raw",
        "parent_hint",
        "recovery_name_hint",
        "recovery_name_hex",
        "name_length",
        "assessment",
    ]
    for name in ("atime", "ctime", "mtime", "crtime"):
        columns.extend((name + "_utc", name + "_seconds", name + "_nanoseconds"))
    csv_file(directory / "metadata.csv", records, columns)
    csv_file(
        directory / "assertions.csv",
        report["assertions"],
        ["assertion_id", "claim", "value", "status", "sources", "scope"],
    )
    csv_file(directory / "issues.csv", report["issues"], ["code", "severity", "nid", "message", "sources"])
    csv_file(
        directory / "directory_links.csv",
        report["directory_links"],
        [
            "parent_nid",
            "target_nid",
            "name",
            "name_hex",
            "name_length",
            "hash_code_recorded",
            "file_type",
            "source",
            "name_source",
        ],
    )
    (directory / "report.html").write_text(report_html(report), encoding="utf-8")
