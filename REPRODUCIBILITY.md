# F2AF reproducibility guide

Use this guide to verify the released code and, when desired, run a new experiment. Summary n=10 JSON records and checksums are included in `results/archived_n10/`; multi-gigabyte raw disk images are omitted from the repository.

## Requirements

- Linux with Python 3.10 or newer.
- f2fs-tools for native F2FS image creation and validation: mkfs.f2fs, sload.f2fs, fsck.f2fs, and dump.f2fs.
- util-linux and host loop-device support for mount and garbage-collection attempts. Sleuth Kit is optional.

On Debian, Ubuntu, or Kali:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip f2fs-tools util-linux sleuthkit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,stats]'
f2af --version
```

## Verify the code

```bash
python3 scripts/verify.py
python3 -m pytest tests/integration -q
./run.sh smoke
```

The verification script runs the unit suite, Ruff, and mypy over the parser and carrier implementations. Integration tests use disposable regular-file images. The smoke command checks common CLI operations and an embedding, recovery, and restoration cycle.

## Run a bounded N=1 pipeline check

```bash
python3 -m f2af.cli experiment \
  --output-dir /tmp/f2af_n1_check \
  --n-images-per-size 1 \
  --image-size-mb 64 \
  --n-stability-reps 1 \
  --n-detection-images 1 \
  --n-clean-images-for-fpr 1 \
  --single-report
```

This runs E1–E4 on disposable generated images. It checks execution and control flow; N=1 findings are not the paper's n=10 results. A fresh filesystem has no active orphan area, so those carrier trials can be reported as not applicable. Mount and garbage-collection outcomes depend on host privileges and loop-device support.

## Reproduce the n=10 protocol

Use a new output directory for every run:

```bash
RUN_DIR="results/reproduction_n10_$(date -u +%Y%m%dT%H%M%SZ)"
python3 -m f2af.cli experiment \
  --output-dir "$RUN_DIR" \
  --n-images-per-size 10 \
  --image-size-mb 64 \
  --n-stability-reps 10 \
  --n-detection-images 10 \
  --n-clean-images-for-fpr 10 \
  --single-report
```

The recorded protocol used artifact seeds 42–51 and clean-control seeds 10042–10051 with 64 MiB regular-file F2FS images. The archived native run took about 9 hours on its reference host; runtime and event outcomes depend on the host, kernel, storage, and f2fs-tools version. This new run is a protocol reproduction, not a bit-for-bit replay of randomized AES-GCM ciphertexts or host-dependent event results. The archived provenance records the historical working-tree state. A clean current checkout does not establish historical source equivalence; if the corresponding source state has been recovered, preserve it separately with its provenance and verify equivalence before claiming exact historical replay.

## Archived findings

The GitHub repository preserves the archived n=10 JSON records and SHA-256 manifest under `results/archived_n10/` (see [SUPPLEMENT.md](SUPPLEMENT.md)), while omitting the multi-gigabyte raw and intermediate disk image records. The compressed corpus contains 70 individual forensic scenario reports at `E3_detection.boundary_cases.cases`. The n=10 summary table in the repository README provides reference values without running the experiment; use `results/archived_n10/` to verify checksums or regenerate figures, or run the experiment commands above to generate a fresh protocol reproduction.

Keep generated images and run outputs outside the source tree when preparing a public commit. Do not use acquired evidence or physical devices as experiment targets.
