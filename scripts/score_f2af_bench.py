#!/usr/bin/env python3
"""Score external detector predictions against an F2AF-Bench manifest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from f2af.benchmark.scoring import score_predictions


def main() -> int:
    parser = argparse.ArgumentParser(description="Score F2AF-Bench detector predictions")
    parser.add_argument("--manifest", required=True, type=Path, help="F2AF-Bench manifest JSON")
    parser.add_argument("--predictions", required=True, type=Path, help="Detector prediction JSON list")
    parser.add_argument("--output", required=True, type=Path, help="Output metrics JSON")
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    predictions = json.loads(args.predictions.read_text(encoding="utf-8"))
    if isinstance(predictions, dict):
        predictions = predictions.get("predictions", [])

    metrics = score_predictions(manifest, predictions)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Wrote F2AF-Bench metrics to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
