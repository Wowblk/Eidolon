# Artifact Evaluation & Reproduction Guide

This guide accompanies the FSE 2026 paper:

> **Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**  
> Zhensheng Xian, Zhen Yan, Yuanliang Chen, Xuelian Cao, Fuchen Ma, Dalong Shi, and Yu Jiang  
> *Proc. ACM Softw. Eng.*, Vol. 3, No. FSE, Article FSE102 (July 2026), 22 pages. DOI: [10.1145/3808109](https://doi.org/10.1145/3808109)

## 1. Scope of this repository

The [public repository](https://github.com/Wowblk/Eidolon) contains later code and transcribed reference tables. The paper's anonymous link has expired. See [data availability](../data/paper/README.md) for the reviewed revision, evidence limits and offline checks.

A local report describes the inputs available when it was generated. A successful short check establishes neither historical trial outcomes nor statistical significance. The time and resource estimates below depend on the host.

## 2. Resource Requirements

| Stage | Recommended CPU / RAM | Disk | Wall-Clock Time |
| --- | --- | --- | --- |
| Build 4 FHE libraries + 5 binaries (`scripts/build_deps.sh` & `build_eidolon.sh`) | 4+ cores, 8 GB RAM | ~4 GB | ~5–10 min |
| Quick end-to-end verification (`experiments/run_all.sh --quick`) | 4+ cores, 8 GB RAM | <100 MB | ~3–5 min |
| Short repeated check (`--reps 3 --seconds 10 --workers 4`) | 4+ cores, 8 GB RAM | <200 MB | ~4–6 min |
| Longer local evaluation (`experiments/run_all.sh --full`, RQ3 only at 24h × 30 reps) | Multi-core Linux server, 32+ GB RAM | ~20 GB | 24h per parallel batch |

## 3. Environment Setup

### Option A: Docker (Recommended on Linux / x86_64)

```bash
docker build -t eidolon:fse2026 .
docker run --rm -v "$(pwd)/results:/workspace/Eidolon/results" eidolon:fse2026
```

To inspect or run individual experiments inside the container:

```bash
docker run --rm -it eidolon:fse2026 bash
```

### Option B: Native Build (macOS arm64/x86_64 & Ubuntu/Debian)

1. Install prerequisites:
   - **macOS**: `brew install llvm cmake gmp ntl cereal`
   - **Ubuntu/Debian**: `sudo apt-get update && sudo apt-get install -y clang cmake build-essential libgmp-dev libntl-dev libcereal-dev python3 curl`
2. Build exact paper library versions (`OpenFHE v1.2.1`, `SEAL v4.1.2`, `HElib v2.3.0`, `TFHE v1.0.1`):
   ```bash
   bash scripts/build_deps.sh
   ```
3. Build `Eidolon` and all four baseline comparison harnesses:
   ```bash
   bash scripts/build_eidolon.sh
   ```

## 4. Artifact Evaluation Checklist (Kick-the-Tires & Full Claims)

### Kick-the-Tires Verification (~3–5 min)

```bash
bash experiments/run_all.sh --quick
```

Expected outputs confirming functionality:
- `build/Eidolon`, `build/BaselineCLFuzz`, `build/BaselineCryptofuzz`, `build/BaselineCDF`, and `build/BaselinePeach` all exist and execute cleanly.
- In `rq1_bugs.json`, `matches_paper_table1` checks totals, per-library counts and report-file presence only. The separate short check covers three cases. Tables 2 and 3 are reference data only.
- `table1_by_library.svg` summarizes the catalog. The Figure 8 discovery times are unavailable.
- `results/runs/reproduction_report.md`, `results/runs/table1_by_library.svg`, and `results/runs/fig9_coverage_trends.svg` are generated without errors.

### Local output and reference tables

| Scope | Command | Output |
| --- | --- | --- |
| **RQ1** (Table 1 catalog) | `python3 experiments/run_rq1_bugs.py` | `results/runs/rq1_bugs.json` |
| **RQ2** (Table 4: SIC/VIC mutation strategies) | `python3 experiments/run_rq2_valid_inputs.py --sic-limit 10000 --max-seconds 86400` | `results/runs/rq2_valid_inputs.json` |
| **RQ2 & RQ3** (Tables 5–6, Fig. 9: 5-tool comparison) | `python3 experiments/run_rq3_coverage.py --seconds 86400 --reps 30 --workers 4` | `results/runs/rq3_coverage.json` |
| **Section 7** (Tables 7–9: Threshold, mutator & seed ablations) | `python3 experiments/run_ablations.py --seconds 43200 --workers 4` | `results/runs/ablations.json` |
| **Report & Archived Paper Tables** | `python3 experiments/analyze_results.py --paper-reference` | `results/runs/reproduction_report.md`, `results/runs/paper_reference_tables.md` |

The report renderer also creates `table1_by_library.svg` and, when local RQ3 data exist, `fig9_coverage_trends.svg`. The Section 7 preset uses 12 h throughout. It cannot establish the 24 h or later results of Tables 8–9.

## 5. Reproducibility Notes & Troubleshooting

- **Measurement units.** LibFuzzer `ft:` counts features. It cannot be read as a count of source lines. The local trend plot shows repetition 1. The per-library summary reports means.
- **Statistical scope.** Thirty repetitions match the count reported in Section 6. Matching that count alone cannot establish parity. For three observations per group without ties the smallest exact two-sided Mann–Whitney p is 0.10. Treat short-run asymptotic p-values as exploratory.
- **Table 8 labels.** The current checkout maps `default` to `coverage`. The historical meaning of “Default” remains unverified.
- **macOS `libFuzzer` not found**: AppleClang does not ship `libclang_rt.fuzzer`. Install Homebrew LLVM (`brew install llvm`) and let `scripts/build_eidolon.sh` auto-detect `/opt/homebrew/opt/llvm/bin/clang++`.
- **LeakSanitizer on macOS**: AddressSanitizer leak detection is unsupported on some macOS versions; experiment scripts set `ASAN_OPTIONS=detect_leaks=0` automatically.
- **OpenFHE BinFHE (`OpenFHE/TFHE`) iteration latency**: Deep boolean circuits invoke many GINX bootstrapping operations; `run_rq3_coverage.py` sets `-timeout=120` so valid deep evaluations are not prematurely flagged as timeouts.
