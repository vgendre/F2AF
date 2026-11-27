#!/usr/bin/env bash
# Reproduce the current n=10, 64 MiB E1-E4 experiment in an isolated container.
set -euo pipefail
cd "${F2AF_WORKDIR:-/work}"
python3 -m pip install --no-cache-dir -e ".[dev,stats]"
python3 scripts/verify.py
python3 -m pytest tests/integration -q
run_dir="results/reproduction_n10_$(date -u +%Y%m%dT%H%M%SZ)"
python3 -m f2af.cli experiment \
  --output-dir "$run_dir" \
  --n-images-per-size "${F2AF_N_IMAGES_PER_SIZE:-10}" \
  --n-stability-reps "${F2AF_N_STABILITY_REPS:-10}" \
  --n-detection-images "${F2AF_N_DETECTION_IMAGES:-10}" \
  --n-clean-images-for-fpr "${F2AF_N_CLEAN_IMAGES_FOR_FPR:-10}" \
  --image-size-mb 64 --single-report
