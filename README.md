# F2AF: F2FS Anti-Forensic Analysis Framework

[![CI Verification](https://github.com/vgendre/F2AF/actions/workflows/ci.yml/badge.svg)](https://github.com/vgendre/F2AF/actions/workflows/ci.yml)
[![Python Standards](https://img.shields.io/badge/Python-3.10%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Reproducibility](https://img.shields.io/badge/Reproducibility-Documented%20Protocol-informational.svg)](REPRODUCIBILITY.md)
[![Forensic Ontology](https://img.shields.io/badge/Ontology-CASE%20%2F%20UCO-orange.svg)](https://caseontology.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Code Quality](https://img.shields.io/badge/Linter-Ruff%20%7C%20Mypy%20Strict-informational.svg)](scripts/verify.py)

**F2AF** is an open-source research framework for studying flash-specific metadata concealment, structural examination, and anomaly detection on the **Flash-Friendly File System (F2FS)**—a log-structured filesystem widely used in modern Android mobile devices and flash storage.

While conventional digital forensics relies heavily on legacy in-place filesystems (such as Ext4 or NTFS), F2FS adopts an append-only, Log-Structured File System (LFS) architecture that segregates filesystem metadata into specialized structures: the **Node Address Table (NAT)**, **Segment Information Table (SIT)**, and dual alternating **Checkpoint (CP)** packs. Standard forensic toolkits typically assume in-place allocation, leaving non-linear flash structures less examined. F2AF studies this domain through two controlled perspectives: **experimental data concealment modeling (anti-forensics)** and **structural/statistical detection and recovery (anti-anti-forensics)**.

> [!NOTE]
> **Research & Ethics Scope**: F2AF is developed strictly for controlled academic research, peer review, and forensic education on synthetic or verified disposable disk images. All carrier mutations employ authenticated encryption (AES-256-GCM) with deterministic transactional sidecars to enable byte-exact restoration and preserve experimental integrity.

---

## Quick Start (< 60s)

Verify the framework and run an end-to-end payload concealment, detection, recovery, and restoration cycle on a disposable 64 MiB F2FS image:

```bash
git clone https://github.com/vgendre/F2AF.git && cd F2AF
./run.sh smoke
```

---

## Key Capabilities

* **🔬 Autonomous F2FS Binary Parser**: Pure-Python, zero-dependency binary decoder for F2FS physical structures (Superblock, NAT, SIT, Checkpoint packs, Inode descriptors) operating independently of host kernel drivers.
* **🛡️ 6 Controlled Carrier Vectors ($T_1$–$T_6$)**: Formal implementation of flash-specific evasion vectors spanning active/stale checkpoint reservation, NAT null-slot re-addressing, SIT tail padding, orphan inode reservation, and low-validity segment reuse.
* **🔍 Multi-Tier Forensic Detection Engine ($D_1$–$D_4$)**:
  * **$D_1$ (Information-Theoretic Entropy)**: Localized Shannon entropy divergence ($\Delta H > 0.5\text{ bits/byte}$) across candidate metadata spans.
  * **$D_2$ (Structural Invariant Verification)**: Cross-verification of journal-resolved NAT/SIT allocations, active checkpoint sequence numbers, and active inode hierarchy linkage.
  * **$D_3$ (Stochastic Markovian Modeling)**: First-order adjacent byte-transition probability estimation evaluated via Jensen–Shannon Divergence (JSD) against uniform references.
  * **$D_4$ (Tool Interoperability Probe)**: Formal consistency probing against The Sleuth Kit (`fls`/`ils`) baseline parsers.
* **⏱️ Evidence Reconstruction & Ontology Interoperability**:
  * Direct carving and timeline reconstruction of active inode MAC timestamps into Sleuth Kit `mactime`-compatible body files.
  * Evidentiary export adhering to **CASE / UCO (Unified Cyber Ontology)** specification formats for formal digital investigation lifecycles.
* **🔁 Reproducible Experimental Protocol ($E_1$–$E_4$)**: Fully deterministic test battery evaluating carrier capacity ($E_1$), operational survivability ($E_2$), detector sensitivity/specificity ($E_3$), and payload boundary scaling ($E_4$).

---

## Carrier Surfaces and Detection Scope

F2AF implements six controlled carrier interfaces across F2FS metadata and allocation structures:

| Key | Technique | Target Area | Typical Capacity (64 MiB) | Detector Coverage |
|---|---|---|---|---|
| `nat` | NAT Null-Slot Embedding | Eligible `NULL`-address NAT entries + 1 B/block slack | ~114 KiB | D1, D2, D3 |
| `checkpoint` | Stale-Checkpoint Reserved-Space Embedding | Reserved bytes in the non-selected checkpoint pack | ~4 KiB | D2 |
| `sit` | SIT Tail-Padding Embedding | Unused 26-byte tail region in selected SIT blocks | ~1.6 KiB (fresh) to ~13 KiB | D1, D2, D3 |
| `orphan` | Orphan-Inode Slot Reuse | Unused inode slots beyond the active orphan count | 0 B fresh (~4 KiB when active) | D1, D2, D3 |
| `nodesl` | Inode Pointer-Array Slack Embedding | Eligible `NULL_ADDR` `i_addr[]` fields in inode blocks | 0 B fresh (~3.6 KiB when active) | D1, D2, D3 |
| `segment` | Low-Validity Segment Reuse | Candidate blocks in non-current Main Area segments | Scales with free segments | D2 |

Reported capacities include the four-byte length-prefix framing header (`orphan` and `nodesl` require prior filesystem activity and report `0 B` on freshly formatted images).

**Implemented checks:**
- **D1 (`EntropyAnomalyDetector`):** Regional Shannon entropy over concatenated candidate NAT/SIT byte spans (threshold: 0.5 bits/byte).
- **D2 (`F2FSStructuralConsistencyDetector`):** Selected-checkpoint resolution, journal-resolved NAT/SIT consistency, node/directory corroboration, and bounded residue checks.
- **D3 (`MarkovChainTransitionDetector`):** Adjacent byte-pair Jensen–Shannon divergence (JSD) against a uniform reference across candidate NAT/SIT spans.
- **D4 (`TSKIntegrationDetector`):** Optional external Sleuth Kit (`fls`/`ils`) probe; excluded from numerical comparisons where F2FS parsing is unsupported by the installed TSK build.

---

## Installation

The package requires Python 3.10 or newer. The verification recorded for this release used Python 3.13.12 on Linux. Native F2FS image creation and validation require f2fs-tools (mkfs.f2fs, sload.f2fs, fsck.f2fs, dump.f2fs). Sleuth Kit and util-linux are optional.

```bash
# OS dependencies (Debian/Ubuntu/Kali)
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip f2fs-tools sleuthkit util-linux

# Isolated Python environment and editable installation
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,stats]'

# Verify CLI installation
f2af --version
f2af --help
```

---

## Usage

F2AF provides a convenience runner script (`run.sh`) for common verification tasks as well as the `f2af` CLI (invocable directly or via `python3 -m f2af.cli`).

**Note:** `hide`, `clear`, `dataset`, and `experiment` write or create image files. Always run them on disposable synthetic images or verified laboratory copies. `reveal` and `clear` require the transaction sidecar written by `hide`.

### `run.sh`

```bash
./run.sh [smoke|verify|integration|experiment|all]
```

| Mode | Description |
|---|---|
| `smoke` | Creates a disposable 64 MiB F2FS image in `/tmp`, executes all core CLI checks and a full `hide`/`reveal`/`clear` round-trip, and removes temporary artifacts (< 60s). |
| `verify` | Runs the software verification gate (`scripts/verify.py`: unit tests, `ruff`, and `mypy`). |
| `integration` | Runs integration tests against disposable regular-file F2FS images. |
| `experiment` | Executes a fresh `n=10`, 64 MiB E1–E4 protocol run in a timestamped output directory. |
| `all` | Sequentially executes `verify`, `integration`, and `experiment`. |

### `f2af` CLI Overview

```
usage: f2af [-v | --version] [-h | --help] COMMAND [ARGS]...
```

| Command | Mode | Description |
|---|---|---|
| `list` | Read-only | List the six carrier interfaces, target regions, and nominal capacities |
| `examples` | Read-only | Print copy-ready CLI usage examples |
| `parse` | Read-only | Parse the F2FS superblock and display filesystem geometry |
| `verify` | Read-only | Compute or compare SHA-256 digests and validate chain-of-custody JSON |
| `reliability` | Read-only | Repeat read-only checks to verify deterministic output stability |
| `estimate` | Read-only | Estimate available payload capacity for a specified carrier |
| `audit` | Read-only | Scan all six carrier regions for capacity and D1–D4 anomaly indicators |
| `export` | Read-only | Export NAT, SIT, and checkpoint metadata to CSV and/or JSON |
| `bench` | Read-only | Benchmark capacity estimation and detector runtime on an image |
| `recover` | Read-only | Extract active-inode metadata (MAC timestamps, types, sizes, names) |
| `timeline` | Read-only | Generate chronological MAC timelines and heuristic timestamp flags |
| `eval` | Reads/writes | Legacy three-metric evaluation and CASE/UCO JSON-LD export |
| `hide` | **Mutates image** | Encrypt (AES-256-GCM) and embed a payload into a carrier region |
| `reveal` | Read-only | Extract and decrypt a payload using the committed transaction sidecar |
| `clear` | **Mutates image** | Hash-verified byte restoration from a committed transaction sidecar |
| `dataset` | **Creates files** | Generate labeled synthetic F2FS datasets |
| `experiment` | **Creates files** | Execute the full E1–E4 experimental protocol |
| `acquire` | **Creates files** | Stream an Android F2FS partition over ADB with SHA-256 verification |

### Command Options

#### `f2af parse`

```
usage: f2af parse [-h] --image IMAGE [--json-out]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Path to the F2FS raw image file (required) |
| `--json-out` | flag | Emit superblock layout fields as machine-readable JSON |

#### `f2af estimate`

```
usage: f2af estimate [-h] --image IMAGE --technique {nat,checkpoint,sit,orphan,nodesl,segment} [--seed SEED]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Path to the F2FS raw image file (required) |
| `--technique` | `nat,checkpoint,sit,orphan,nodesl,segment` | Carrier interface to evaluate (required) |
| `--seed` | `INT` | RNG seed (`default=0`) |

#### `f2af audit`

```
usage: f2af audit [-h] --image IMAGE [--output OUTPUT] [--seed SEED]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Path to the F2FS raw image file (required) |
| `--output` | `PATH` | Optional JSON output path for capacity and detector findings |
| `--seed` | `INT` | RNG seed (`default=0`) |

#### `f2af export`

```
usage: f2af export [-h] --image IMAGE [--output-dir DIR] [--format {json,csv,both}] [--seed SEED]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Path to the F2FS raw image file (required) |
| `--output-dir` | `DIR` | Output directory (`default=results/export`) |
| `--format` | `json,csv,both` | Export format (`default=both`) |
| `--seed` | `INT` | RNG seed (`default=0`) |

#### `f2af hide`, `f2af reveal`, and `f2af clear`

```
usage: f2af hide   [-h] --image IMAGE --technique KEY --input FILE --passphrase TEXT [--seed SEED] [--allow-structural-change]
usage: f2af reveal [-h] --image IMAGE --technique KEY --output FILE --passphrase TEXT [--seed SEED]
usage: f2af clear  [-h] --image IMAGE --technique KEY [--seed SEED] [--yes]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Working copy of the F2FS image (required) |
| `--technique` | `nat,checkpoint,sit,orphan,nodesl,segment` | Target carrier interface (required) |
| `--input` / `--output` | `PATH` | Input payload file (`hide`) or destination file (`reveal`) |
| `--passphrase` | `TEXT` | Passphrase for AES-256-GCM key derivation (prompted if omitted) |
| `--allow-structural-change` | flag | Required to authorize structural mutations (`checkpoint`, `nodesl`) |
| `--yes`, `-y` | flag | Skip interactive confirmation when running `clear` |

#### `f2af recover` and `f2af timeline`

```
usage: f2af recover  [-h] --image IMAGE [--output-dir DIR] [--format {json,csv,both}] [--max-nat-blocks N] [--include-deleted] [--seed SEED]
usage: f2af timeline [-h] --image IMAGE [--output-dir DIR] [--format {json,csv,body,all}] [--max-nat-blocks N] [--no-deleted] [--anomalies-only] [--seed SEED]
```

| Option | Choice / Type | Description |
|---|---|---|
| `--image` | `PATH` | Path to the F2FS raw image file (required) |
| `--output-dir` | `DIR` | Destination directory (`default=results/recovery` or `results/timeline`) |
| `--format` | `json,csv,both` / `all,body` | `body` emits Sleuth Kit `mactime`-compatible body files |
| `--max-nat-blocks` | `INT` | Maximum NAT blocks scanned (`default=128`, ~58k NIDs) |
| `--anomalies-only` | flag | Restrict tabular preview output to flagged timestamp anomalies |

#### `f2af verify`, `f2af reliability`, and `f2af experiment`

```
usage: f2af verify      [-h] --image IMAGE [--expected-sha256 HEX] [--coc JSON] [--output JSON]
usage: f2af reliability [-h] --image IMAGE [--repetitions N] [--seed SEED] [--no-audit] [--output JSON]
usage: f2af experiment  [-h] [--dry-run] [--no-real-images] [--pendrive DIR] [--output-dir DIR] [overrides...]
```

For full options on any subcommand, run `f2af COMMAND --help`.

---

## Usage Examples

Create and inspect a disposable 64 MiB F2FS image:

```bash
truncate -s 64M /tmp/f2af_test.img
mkfs.f2fs -f /tmp/f2af_test.img

f2af parse    --image /tmp/f2af_test.img
f2af verify   --image /tmp/f2af_test.img
f2af estimate --image /tmp/f2af_test.img --technique nat
f2af audit    --image /tmp/f2af_test.img --output /tmp/f2af_audit.json
f2af export   --image /tmp/f2af_test.img --output-dir /tmp/f2af_export --format both
```

Perform an encrypted payload embedding, recovery, and hash-verified restoration cycle:

```bash
printf 'laboratory payload\n' > /tmp/f2af_payload.txt
f2af hide   --image /tmp/f2af_test.img --technique nat \
            --input /tmp/f2af_payload.txt --passphrase 'temporary-lab-passphrase'
f2af reveal --image /tmp/f2af_test.img --technique nat \
            --output /tmp/f2af_recovered.txt --passphrase 'temporary-lab-passphrase'
cmp /tmp/f2af_payload.txt /tmp/f2af_recovered.txt
f2af clear  --image /tmp/f2af_test.img --technique nat --yes
```

Extract active-inode metadata, generate a MAC timeline, and verify deterministic repeatability:

```bash
f2af recover     --image /tmp/f2af_test.img --output-dir /tmp/f2af_recovery --format both
f2af timeline    --image /tmp/f2af_test.img --output-dir /tmp/f2af_timeline --format all
f2af reliability --image /tmp/f2af_test.img --repetitions 3
```

Alternatively, run the entire end-to-end verification check in one command:

```bash
./run.sh smoke
```

---

## Reproducibility and Verification

### Determinism Scope

| Component | Deterministic | Notes |
|---|---|---|
| F2FS geometry and metadata parsing | Yes | Pure binary decoding; byte-exact for a given image |
| Carrier capacity estimation | Yes | Computed deterministically from selected filesystem state |
| Internal detectors (D1–D3) | Yes | Fixed thresholds; identical outcomes on identical images |
| Synthetic workload generation | Conditional | Seeded via `f2af.determinism.set_global_seed()`; depends on `mkfs.f2fs` version |
| Payload recovery round-trip | Yes | Exact plaintext recovery was recorded in the separate n=10 evidence archive; per-technique outcomes appear below. |
| AES-256-GCM ciphertexts | No | Nonces are freshly sampled per RFC 5116; ciphertexts vary across runs by design |

### Software Verification Gate

```bash
# Run unit tests, Ruff lint checks, and mypy static typing (parser/techniques)
python3 scripts/verify.py

# Run full unit and integration test suites
python3 -m pytest tests/unit tests/integration -q
```

### Reproducing the Ten-Seed Study (`E1`–`E4`)

The manuscript design evaluates 10 artifact seeds (`42`–`51`) and 10 clean-control seeds (`10042`–`10051`) on generated 64 MiB F2FS images. Always direct output to a fresh timestamped directory:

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

Run a bounded native N=1 pipeline check on disposable generated images:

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

This checks execution and control flow. N=1 output is not a reproduction of the paper's n=10 findings.

See [REPRODUCIBILITY.md](REPRODUCIBILITY.md) for the complete reproduction workflow and [SUPPLEMENT.md](SUPPLEMENT.md) for the archived n=10 experimental data manifest, checksums, and provenance.

---

## Experimental Results (n=10 Study Corpus)

| Experiment | Scope | Recorded findings |
|---|---|---|
| E1 — Carrier operations | Ten artifact seeds and six carriers; reopened readback and hash-checked clear | 800/800 applicable writes achieved exact readback and byte-range containment; the orphan carrier was inapplicable. |
| E2 — Event outcomes | fsck.f2fs, mount/unmount, garbage collection, and truncation proxy | Completed fsck and truncation-proxy trials are summarized below. Mount and garbage-collection setup failed because loop devices were unavailable. |
| E3 — Detection | D1–D3, four payload classes, four requested fill levels, and clean controls | Per-detector and per-carrier eligible counts and alerts are shown below; inconclusive scopes remain identified. |
| E4 — Payload and size | Repeated ASCII and AES-256-GCM payloads; 8/64/512/4096 B | Largest successfully tested payloads are shown below; filesystem occupancy was not tested. |

The following values summarize the archived n=10 JSON records. The raw evidence archive is shared separately (see [SUPPLEMENT.md](SUPPLEMENT.md)); this repository contains the code, not the experiment result files.

| Technique | Mean raw capacity (B) | Completed E2 readback | Eligible E3 trials | Largest E4 readback (B) | D1 alerts | D2 alerts | D3 alerts |
|---|---:|---:|---:|---:|---:|---:|---:|
| T1 NAT | 116,504 | 20/20 | 160 | 4,096 | 120/160 | 160/160 | 120/160 |
| T2 Checkpoint | 4,010 | 20/20 | 160 | 512 | Inconclusive | 160/160 | Inconclusive |
| T3 SIT | 1,664 | 20/20 | 160 | 512 | 120/160 | 160/160 | 120/160 |
| T5 Inode-address | 3,673.6 | Not assessed | 160 | 512 | Inconclusive | 160/160 | Inconclusive |
| T6 Segment | 73,728 | 20/20 | 160 | 4,096 | Inconclusive | 0/160 | Inconclusive |

E1 capacity averages use ten 64 MiB generated images and include the four-byte framing header. E2 totals combine completed fsck.f2fs and truncation-proxy trials (10 each); T5 fsck.f2fs trials failed and were not scored. E3 counts aggregate four fill levels, four payload types, and ten seeds. Repeated conditions share baseline seeds and are not independent device populations.

### Experimental Proof Files & Data Artifacts

To ensure all reported measurements are fully auditable and verifiable, the experimental results are preserved in structured JSON records (detailed in [SUPPLEMENT.md](SUPPLEMENT.md)):

* **`f2af_study_corpus_n10.json.gz`** (legacy: `ALL_experiments_combined.json`): Complete machine-readable experimental metrics covering all 240 carrier trials ($E_1$–$E_4$) supporting the numerical values shown in the tables above (compressed for git repository distribution; auto-loaded as `.json.gz` or uncompressed `.json`).
* **`execution_provenance.json`** (legacy: `environment_2026-10-20...json`): Documents the reference testbed platform, Linux kernel, `f2fs-tools` version, and execution timestamps (recording **32,937.39 seconds / ~9.15 hours** of native execution).
* **`metadata_recovery_validation.json`**: Preserves the active-inode metadata recovery validation records (140 active inodes, 1,680 fields) across 20 synthetic baselines.
* **`SHA256SUMS.txt`**: Cryptographic SHA-256 hash manifest enabling independent verification that data files are complete and unaltered.

These files are organized directly under `results/archived_n10/`. Publication figures (`fig_e1` through `fig_e4`) can be generated directly using:
```bash
python3 scripts/plot_experiments.py --results-dir results/archived_n10
```

---

## Empirical Boundary Conditions & Threat Model Scope

In alignment with open science and rigorous peer review standards, the empirical boundaries and experimental assumptions of the reported corpus are explicitly delimited:

* **Filesystem Allocation State**: The `orphan` inode carrier requires prior unlinked file operations; on freshly formatted images lacking unlinked open handles, orphan capacity is strictly 0 B.
* **Detection Sensitivity Trade-offs**: Structural detector D2 enforces metadata consistency invariants; consequently, payloads confined to unallocated regular data blocks (`segment`) do not trigger structural alerts. Information-theoretic (D1) and Markovian (D3) models are calibrated specifically for structured metadata tables (NAT/SIT).
* **Forensic Tool Interoperability**: Sleuth Kit (`fls`/`ils`) F2FS parsing remains unsupported in upstream distributions, corroborating the research necessity for F2AF's independent parser.
* **Host Virtualization Constraints**: Mount operations and kernel-level garbage collection require privileged loop-device support; containerized environments evaluate structural survivability via native `fsck.f2fs` integrity checks and deterministic truncation proxies.
* **Metadata Carving Scope**: Active inode metadata parsing was verified with zero observed field discrepancies across all tested baseline images (140/140 active inodes, 1,680/1,680 individual metadata fields examined across 20 synthetic baselines). Carving of truncated deleted inodes, content block reassembly, and path reconstruction following parent directory destruction are treated as separate forensic disciplines.

---

## Repository Structure

The source release contains the runnable framework, experiment pipeline, schemas, verification scripts, and tests:

```text
F2AF/
├── f2af/                       # Pure-Python framework (parser, carriers, detectors, CLI)
├── experiments/                # Pipeline runners (E1–E4) and report generation
├── tests/                      # Verification test suites (unit and integration)
├── scripts/                    # Verification, plotting, and forensic utilities
│   ├── verify.py
│   └── plot_experiments.py
├── results/
│   └── archived_n10/           # Curated experimental proof records
│       ├── f2af_study_corpus_n10.json.gz
│       ├── execution_provenance.json
│       ├── metadata_recovery_validation.json
│       └── SHA256SUMS.txt
├── schemas/                    # Benchmark input/output schemas
├── AUTHORS.md
├── CITATION.cff
├── Dockerfile
├── LICENSE
├── README.md
├── REPRODUCIBILITY.md
├── SUPPLEMENT.md               # Details experimental proof files, verification, and provenance
├── pyproject.toml
├── requirements.txt
└── run.sh
```

> [!NOTE]
> The curated experimental proof records are preserved in `results/archived_n10/`. The primary study corpus is provided as `f2af_study_corpus_n10.json.gz` (36.9 MB) so it can be cloned directly without exceeding repository file-size limits. `scripts/plot_experiments.py` automatically reads either the compressed `.gz` or uncompressed `.json` format.

---

## Citation and License

Released under the **MIT License**; see [LICENSE](LICENSE). Software citation metadata is provided in [CITATION.cff](CITATION.cff).

```bibtex
@software{f2af2026,
  author  = {Gendre, Vinod and Bharadwaj, Nitesh K.},
  title   = {{F2AF}: F2FS Anti-Forensic Analysis Framework},
  year    = {2026},
  version = {1.1.1},
  license = {MIT},
  note    = {Department of Computer Science and Engineering, National Institute of Technology Raipur}
}
```
