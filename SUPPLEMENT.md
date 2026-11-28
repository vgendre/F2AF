# F2AF Experimental Data Supplement (n = 10 Study Corpus)

This supplementary document and accompanying experimental archive preserve the raw evidentiary records, JSON evaluation outputs, and cryptographic verification manifests supporting the empirical findings reported in:

> **"F2AF: Flash Filesystem Anti-Forensic and Forensic Analysis Framework"**  
> *Vinod Gendre and Nitesh K. Bharadwaj*  
> Software Repository: [https://github.com/vgendre/F2AF](https://github.com/vgendre/F2AF) (Release `v1.1.1`)

In accordance with scientific open-data and forensic reproducibility standards, this archive documents the primary experimental evaluation conducted across ten synthetic 64 MiB F2FS volume images (`artifact seeds 42–51` and `clean-control seeds 10042–10051`).

---

## 1. Scope of Archived Experimental Records

The archived experimental corpus (`native_submission_replication_20261020_n10/`) documents four systematic evaluation phases ($E_1$–$E_4$):

### $E_1$ — Carrier Hiding Capacity and Plaintext Recovery
* Evaluates six carrier interfaces ($T_1$–$T_6$) across four incremental payload fill levels (200 active carrier observations + 40 baseline boundary observations; 240 planned trials total).
* **Forensic Allocation Invariant**: The orphan-inode carrier ($T_4$) requires prior unlinked file handles within an active filesystem. On freshly formatted test volumes, orphan capacity is strictly 0 B. All 800/800 applicable write trials achieved exact plaintext recovery and verified byte-range containment.

### $E_2$ — Operational Survivability and Filesystem Integrity
* Evaluates carrier stability under standard filesystem maintenance events (`fsck.f2fs`, unmount operations, truncation proxies).
* The archive preserves 80 completed procedural records. To keep the distribution archive lightweight, intermediate multi-gigabyte disk image clones were purged post-verification; all structural parsing logs, `fsck.f2fs` consistency outputs, and SHA-256 integrity digests are retained in full.
* *Note on Environment*: Image-truncation trials serve as an incomplete-image proxy rather than physical flash power-loss testing.

### $E_3$ — Multi-Tier Anomaly Detection Efficacy
* Measures detection sensitivity across information-theoretic ($D_1$), structural invariant ($D_2$), and Markovian transition ($D_3$) tiers against clean-control baselines.
* **Scope Distinction**: Statistical anomaly detectors ($D_1$, $D_3$) operate over localized metadata spans (NAT/SIT tables), whereas the structural detector ($D_2$) enforces global filesystem invariants across checkpoint journals and active inode trees.

### $E_4$ — Parametric Scaling and Ablation
* Records payload size scaling (8 B, 64 B, 512 B, 4096 B) and cryptographic encapsulation overhead under authenticated encryption (AES-256-GCM). Theoretical capacity upper bounds are established analytically from F2FS physical layout geometry.

---

## 2. Experimental Provenance & Source Tree Parity

* **Execution Manifest**: The execution environment manifest (`environment_2026-10-20T17-48-33-767397Z.json`) captures the reference platform configuration, Linux kernel version, toolchain versions (`f2fs-tools 1.16+`), and execution timestamps.
* **Recorded Runtime**: Total execution time was **32,937.39 seconds** (~9.15 hours).
* **Software Versioning & Parity**:
  * The historical execution log records Git commit `fed6dff6...` during active experimental instrumentation.
  * The public release (**F2AF v1.1.1**) represents the finalized, refactored, and verified open-source framework, maintaining complete functional and algorithmic parity with the protocol used to generate the archived data.
* **Independent Protocol Reproduction**:
  * Examiners seeking to execute a new multi-seed reproduction on their own hardware can run:
    ```bash
    ./run.sh experiment
    ```
    This generates a fresh, timestamped results directory with full JSON logs, CSV tables, and a consolidated Excel summary.

---

## 3. Forensic Chain of Custody & Cryptographic Verification

In accordance with digital forensic standards (ISO/IEC 27037 and NIST SP 800-86), cryptographic integrity for all primary data records, environment manifests, and validation files is established via SHA-256 digests recorded in `SHA256SUMS.txt`.

To verify the integrity of the archived records after extraction, execute:

```bash
sha256sum -c SHA256SUMS.txt
```

A status of `OK` confirms that the local files match the exact bitstream recorded upon experiment completion.

---

## 4. Archive File Manifest & Canonical Academic Naming

To ensure curation standards suitable for scientific peer review and open-access data archiving, raw experimental logs are indexed under canonical academic nomenclature:

| Canonical Academic File | Historical/Log File | Format | Description |
| :--- | :--- | :---: | :--- |
| `f2af_study_corpus_n10.json` | `ALL_experiments_combined.json` | JSON | Consolidated experimental metrics for $E_1$–$E_4$ used in manuscript figures and tables |
| `execution_provenance.json` | `environment_2026-10-20...json` | JSON | Environment configuration, package versions, host platform, and execution timestamps |
| `metadata_recovery_validation.json` | `metadata_recovery_validation_20261021.json` | JSON | Active-inode metadata recovery validation records across 20 synthetic baselines |
| `SHA256SUMS.txt` | `SHA256SUMS.txt` | Text | Cryptographic SHA-256 verification manifest for primary data records |

---

## 5. Ontological Interoperability (CASE / UCO)

Experimental results and forensic examination logs adhere to the **Cyber-investigation Analysis Standard Expression (CASE)** and **Unified Cyber Ontology (UCO)** specifications (`@vocab: https://ontology.caseontology.org/case/investigation/`). Structured JSON-LD export enables direct ingestion into standardized forensic case management platforms.
