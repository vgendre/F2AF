#!/usr/bin/env bash
# F2AF local verification; experiments are opt-in and always use a fresh output directory.
#
# Usage: ./run.sh [smoke|verify|integration|experiment|all]
#   smoke       Quick reviewer check: creates a fresh 64 MiB disposable image and
#               exercises every read-only command plus one full hide/reveal/clear cycle.
#               No output directory is kept. Completes in < 60 seconds.
#   verify      Unit tests + Ruff lint + mypy (parser/technique modules).
#   integration Integration tests using disposable F2FS images (requires f2fs-tools).
#   experiment  Full n=10 E1-E4 protocol reproduction (~9 hours; requires f2fs-tools).
#   all         verify + integration + experiment.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

case "${1:-verify}" in
  smoke)
    command -v mkfs.f2fs >/dev/null || { echo "Install f2fs-tools first (apt-get install -y f2fs-tools)." >&2; exit 2; }
    IMG="$(mktemp /tmp/f2af_smoke_XXXXXX.img)"
    PAYLOAD="$(mktemp /tmp/f2af_payload_XXXXXX.txt)"
    RECOVERED="$(mktemp /tmp/f2af_recovered_XXXXXX.txt)"
    trap 'rm -f "$IMG" "${IMG}".f2af-*.json "$PAYLOAD" "$RECOVERED"' EXIT
    truncate -s 64M "$IMG"
    mkfs.f2fs -f "$IMG" >/dev/null 2>&1
    printf 'F2AF reviewer smoke-test payload\n' > "$PAYLOAD"
    echo "[smoke] parse    ..." && python3 -m f2af.cli parse     --image "$IMG" >/dev/null
    echo "[smoke] verify   ..." && python3 -m f2af.cli verify    --image "$IMG" >/dev/null
    echo "[smoke] estimate ..." && python3 -m f2af.cli estimate  --image "$IMG" --technique nat >/dev/null
    echo "[smoke] audit    ..." && python3 -m f2af.cli audit     --image "$IMG" >/dev/null
    echo "[smoke] export   ..." && python3 -m f2af.cli export    --image "$IMG" --output-dir /tmp/f2af_smoke_export --format csv >/dev/null
    echo "[smoke] hide     ..." && python3 -m f2af.cli hide      --image "$IMG" --technique nat --input "$PAYLOAD" --passphrase 'smoke-pass' >/dev/null
    echo "[smoke] reveal   ..." && python3 -m f2af.cli reveal    --image "$IMG" --technique nat --output "$RECOVERED" --passphrase 'smoke-pass' >/dev/null
    cmp "$PAYLOAD" "$RECOVERED" && echo "[smoke] round-trip PASS"
    echo "[smoke] clear    ..." && python3 -m f2af.cli clear     --image "$IMG" --technique nat --yes >/dev/null
    echo "[smoke] reliability ..." && python3 -m f2af.cli reliability --image "$IMG" --repetitions 2 >/dev/null
    echo "[smoke] recover  ..." && python3 -m f2af.cli recover   --image "$IMG" --output-dir /tmp/f2af_smoke_recovery >/dev/null
    echo "[smoke] timeline ..." && python3 -m f2af.cli timeline  --image "$IMG" --output-dir /tmp/f2af_smoke_timeline >/dev/null
    rm -rf /tmp/f2af_smoke_export /tmp/f2af_smoke_recovery /tmp/f2af_smoke_timeline
    echo ""
    echo "=== F2AF smoke test: ALL PASS ==="
    ;;
  verify)
    python3 scripts/verify.py
    ;;
  integration)
    python3 -m pytest tests/integration -q
    ;;
  experiment)
    command -v mkfs.f2fs >/dev/null || { echo "Install f2fs-tools first." >&2; exit 2; }
    run_dir="results/reproduction_n10_$(date -u +%Y%m%dT%H%M%SZ)"
    python3 -m f2af.cli experiment \
      --output-dir "$run_dir" --n-images-per-size 10 --image-size-mb 64 \
      --n-stability-reps 10 --n-detection-images 10 \
      --n-clean-images-for-fpr 10 --single-report
    ;;
  all)
    python3 scripts/verify.py
    python3 -m pytest tests/integration -q
    command -v mkfs.f2fs >/dev/null || { echo "Install f2fs-tools first." >&2; exit 2; }
    run_dir="results/reproduction_n10_$(date -u +%Y%m%dT%H%M%SZ)"
    python3 -m f2af.cli experiment \
      --output-dir "$run_dir" --n-images-per-size 10 --image-size-mb 64 \
      --n-stability-reps 10 --n-detection-images 10 \
      --n-clean-images-for-fpr 10 --single-report
    ;;
  *)
    echo "Usage: $0 [smoke|verify|integration|experiment|all]" >&2
    exit 2
    ;;
esac
