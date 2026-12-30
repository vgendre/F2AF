# F2AF Experimental Data Supplement (n = 10 Study Corpus)

This document describes the archived experimental records and integrity manifest associated with the F2AF research framework:

> **"F2AF: F2FS Anti-Forensic Analysis Framework"**  
> *Vinod Gendre and Nitesh K. Bharadwaj*  
> Software Repository: [https://github.com/vgendre/F2AF](https://github.com/vgendre/F2AF) (Release `v1.1.2`)

This archive documents evaluation using twenty synthetic 64 MiB F2FS baseline images: ten artifact baselines (seeds 42–51) and ten unmodified controls (seeds 10042–10051). The four experiments reuse these baseline images under different conditions.

---

## 1. Experimental Proof Files Manifest

The experimental archive contains the following primary proof files under `results/archived_n10/`:

| File Name | Format | Size | Description |
| :--- | :---: | :---: | :--- |
| **`f2af_study_corpus_n10.json.gz`**<br>*(legacy: `ALL_experiments_combined.json`)* | JSON.GZ | 37.0 MiB (38.8 MB) | Machine-readable experimental metrics covering $E_1$ (240 capacity observations), $E_2$ (240 stability observations), $E_3$ detection results, and $E_4$ ablations (auto-loaded in `.gz` or uncompressed `.json` format; uncompressed SHA-256: `1fd1fc373087bea41fc555d306b2fa3f025633bdbb20230dcd94154491445d6a`). |
| **`execution_provenance.json`**<br>*(legacy: `environment_2026-10-20...json`)* | JSON | 957 B | Host platform configuration, Linux kernel version, package versions (`f2fs-tools`), git commit, and UTC run timestamp. |
| **`metadata_recovery_validation.json`** | JSON | 9.6 KiB (9.9 KB) | Active-inode metadata recovery validation records across 20 synthetic baselines (140 active inodes, 1,680 fields). |
| **`SHA256SUMS.txt`** | Text | 288 B | Cryptographic SHA-256 verification manifest covering the three JSON/JSON.GZ proof files. |

---

## 2. Integrity Verification & Figure Generation

### Cryptographic Verification

To verify that the proof files match the exact recorded cryptographic hashes bit-for-bit, execute from `results/archived_n10`:

```bash
cd results/archived_n10
sha256sum -c SHA256SUMS.txt
```

A status of `OK` confirms that the files match the recorded SHA-256 digests. This verifies file integrity relative to the manifest, not the authenticity of the experimental procedure or scientific validity of the findings.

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

The E1–E4 experimental plotting outputs can be generated using the following script. Publication-specific figure formats may require separate artwork or analysis sources:

```bash
python3 scripts/plot_experiments.py --results-dir results/archived_n10
```

---

## 3. Summary of Experimental Scope ($E_1$–$E_4$)

The archived experimental corpus in `results/archived_n10/` documents four systematic evaluation phases (originally produced in run directory `native_submission_replication_20261020_n10/`):

* **$E_1$ — Carrier Capacity & Plaintext Recovery**:
  * Evaluates six candidate carrier interfaces across four requested utilization levels (240 planned trials; 200 applicable and 40 unavailable).
  * The orphan-inode region was unavailable in the ten experimental baselines. All 200 applicable E1 trials achieved exact payload recovery, image restoration and byte-range containment.
* **$E_2$ — Operational Survivability & Filesystem Integrity**:
  * Examines recovery following completed filesystem checks on intact and truncated images. Mount/unmount and garbage-collection attempts did not yield recovery measurements.
  * 80 completed procedural records are preserved with parsing logs and fsck outputs. Intermediate multi-gigabyte disk image clones were purged to keep the archive lightweight.
* **$E_3$ — Multi-Tier Anomaly Detection Efficacy**:
  * Evaluates Shannon entropy ($D_1$), structural consistency ($D_2$), and adjacent-byte-pair Jensen–Shannon divergence ($D_3$). The 800 applicable modified conditions yielded 4,800 decisions across both scoring views and 680 distinct modified-image digests.
  * The statistical screens examine selected metadata regions; D2 examines selected metadata relationships and bounded residue indicators. In the whole-image view, structural examination alerted on 580 distinct modified images and the statistical screens supplied no additional image alerts. Both statistical methods were inconclusive on all ten unmodified controls. The archive also contains all 70 forensic scenario reports under `E3_detection.boundary_cases.cases` (seven scenarios, ten baselines each); these include simulated residue, timestamp changes and truncated acquisitions.
* **$E_4$ — Parametric Scaling & Ablation**:
  * Records payload size scaling (8 B, 64 B, 512 B, 4096 B) and cryptographic encapsulation overhead under authenticated encryption (AES-256-GCM).

---

## 4. Execution Provenance

* **Recorded Runtime**: Total execution time recorded in `f2af_study_corpus_n10.json.gz` (`total_elapsed_s`) was **32,937.39 seconds** (~9.15 hours).
* **Software Versioning**: `execution_provenance.json` records Git commit `fed6dff6...` (with `"git_dirty": true`) during experimental data acquisition. The released F2AF framework documents the E1–E4 protocol. The historical flag is distinct from the current working-tree status. Exact historical execution requires the corresponding contemporaneous source state; the archived provenance and observations must remain unchanged.
* **Independent Replication**: Anyone can execute a fresh multi-seed reproduction on their own machine using the public framework:
  ```bash
  ./run.sh experiment
  ```

---

## 5. Forensic Ontology Interoperability (CASE / UCO)

The `f2af eval` exporter outputs experimental CASE/UCO-inspired JSON-LD using CASE/UCO context URIs (`@vocab: https://ontology.caseontology.org/case/investigation/`) and project-defined properties; interoperability, schema conformance, and investigation-lifecycle compliance have not been externally validated. The archived study records in `results/archived_n10/` use F2AF's native experiment JSON schema.
