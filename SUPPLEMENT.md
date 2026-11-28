# F2AF Experimental Data Supplement (n = 10 Study Corpus)

This supplementary document describes the experimental proof files, evaluation outputs, and cryptographic verification manifests supporting the empirical findings reported in:

> **"F2AF: F2FS Anti-Forensic Analysis Framework"**  
> *Vinod Gendre and Nitesh K. Bharadwaj*  
> Software Repository: [https://github.com/vgendre/F2AF](https://github.com/vgendre/F2AF) (Release `v1.1.1`)

This archive documents the primary experimental evaluation conducted across ten synthetic 64 MiB F2FS volume images (`artifact seeds 42–51` and `clean-control seeds 10042–10051`).

---

## 1. Experimental Proof Files Manifest

The experimental archive contains the following primary proof files under `results/archived_n10/`:

| File Name | Format | Size | Description |
| :--- | :---: | :---: | :--- |
| **`f2af_study_corpus_n10.json.gz`**<br>*(legacy: `ALL_experiments_combined.json`)* | JSON.GZ | 36.9 MB | Complete machine-readable experimental metrics covering all 240 carrier trials ($E_1$–$E_4$) reported in the manuscript tables (auto-loaded in `.gz` or uncompressed `.json` format; uncompressed SHA-256: `1fd1fc373087bea41fc555d306b2fa3f025633bdbb20230dcd94154491445d6a`). |
| **`execution_provenance.json`**<br>*(legacy: `environment_2026-10-20...json`)* | JSON | 957 B | Host platform configuration, Linux kernel version, package versions (`f2fs-tools`), and execution timestamps. |
| **`metadata_recovery_validation.json`** | JSON | 9.8 KB | Active-inode metadata recovery validation records across 20 synthetic baselines (140 active inodes, 1,680 fields). |
| **`SHA256SUMS.txt`** | Text | 338 B | Cryptographic SHA-256 verification manifest covering the primary proof files. |

---

## 2. Integrity Verification & Figure Generation

### Cryptographic Verification

To verify that the proof files match the exact recorded cryptographic hashes bit-for-bit, execute from `results/archived_n10`:

```bash
cd results/archived_n10
sha256sum -c SHA256SUMS.txt
```

A status of `OK` confirms that the files are intact, authentic, and complete.

### Repository Structure & Figure Generation

The proof files are located in `results/archived_n10/`:

```text
F2AF/
└── results/
    └── archived_n10/
        ├── f2af_study_corpus_n10.json.gz
        ├── execution_provenance.json
        ├── metadata_recovery_validation.json
        └── SHA256SUMS.txt
```

All publication figures (`fig_e1` through `fig_e4`) can be generated directly using:

```bash
python3 scripts/plot_experiments.py --results-dir results/archived_n10
```

---

## 3. Summary of Experimental Scope ($E_1$–$E_4$)

The archived experimental corpus (`native_submission_replication_20261020_n10/`) documents four systematic evaluation phases:

* **$E_1$ — Carrier Capacity & Plaintext Recovery**:
  * Evaluates six carrier interfaces ($T_1$–$T_6$) across four incremental payload fill levels (200 active carrier observations + 40 baseline boundary observations; 240 planned trials total).
  * On freshly formatted images without active unlinked open handles, orphan inode capacity is strictly 0 B. All 800/800 applicable write trials achieved exact plaintext recovery and verified byte-range containment.
* **$E_2$ — Operational Survivability & Filesystem Integrity**:
  * Evaluates carrier stability under standard filesystem maintenance events (`fsck.f2fs`, unmount operations, truncation proxies).
  * 80 completed procedural records are preserved with parsing logs and fsck outputs. Intermediate multi-gigabyte disk image clones were purged to keep the archive lightweight.
* **$E_3$ — Multi-Tier Anomaly Detection Efficacy**:
  * Evaluates detector sensitivity across information-theoretic ($D_1$), structural invariant ($D_2$), and Markovian transition ($D_3$) tiers against clean-control baselines.
  * Statistical anomaly detectors ($D_1$, $D_3$) evaluate localized metadata spans (NAT/SIT tables), whereas the structural detector ($D_2$) enforces global filesystem invariants.
* **$E_4$ — Parametric Scaling & Ablation**:
  * Records payload size scaling (8 B, 64 B, 512 B, 4096 B) and cryptographic encapsulation overhead under authenticated encryption (AES-256-GCM).

---

## 4. Execution Provenance

* **Recorded Runtime**: Total execution time was **32,937.39 seconds** (~9.15 hours).
* **Software Versioning**: The historical execution log records Git commit `fed6dff6...` during experimental data acquisition. The accompanying public release (**F2AF v1.1.1**) on GitHub represents the finalized, refactored open-source framework, maintaining complete functional and algorithmic parity with the archived protocol.
* **Independent Replication**: Anyone can execute a fresh multi-seed reproduction on their own machine using the public framework:
  ```bash
  ./run.sh experiment
  ```

---

## 5. Forensic Ontology Interoperability (CASE / UCO)

Experimental evaluation records adhere to the **Cyber-investigation Analysis Standard Expression (CASE)** and **Unified Cyber Ontology (UCO)** specifications (`@vocab: https://ontology.caseontology.org/case/investigation/`) for structured integration into standard digital forensic lifecycles.
