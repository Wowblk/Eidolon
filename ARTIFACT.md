# Artifact Evaluation & Reproduction Guide

This guide accompanies the FSE 2026 paper:

> **Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**  
> Zhensheng Xian, Zhen Yan, Yuanliang Chen, Xuelian Cao, Fuchen Ma, Dalong Shi, and Yu Jiang  
> *Proc. ACM Softw. Eng.*, Vol. 3, No. FSE, Article FSE102 (July 2026), 22 pages. DOI: [10.1145/3808109](https://doi.org/10.1145/3808109)

## 1. Open Science & Permanent Availability

This public repository ([`https://github.com/Wowblk/Eidolon`](https://github.com/Wowblk/Eidolon)) is the **permanent official release** of the Eidolon artifact, superseding the temporary anonymous review repository (`anonymous.4open.science`) referenced in Section 10 of the paper.

## 2. Resource Requirements

| Stage | Recommended CPU / RAM | Disk | Wall-Clock Time |
| --- | --- | --- | --- |
| Build 4 FHE libraries + 5 binaries (`scripts/build_deps.sh` & `build_eidolon.sh`) | 4+ cores, 8 GB RAM | ~4 GB | ~5–10 min |
| Quick end-to-end verification (`experiments/run_all.sh --quick`) | 4+ cores, 8 GB RAM | <100 MB | ~3–5 min |
| Multi-repetition statistical check (`--reps 3 --seconds 10 --workers 4`) | 4+ cores, 8 GB RAM | <200 MB | ~4–6 min |
| Full paper evaluation (`experiments/run_all.sh --full`, 24h × 30 reps) | Multi-core Linux server, 32+ GB RAM | ~20 GB | 24h per parallel batch |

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
- `results/runs/rq1_bugs.json` reports `"matches_paper_table1": true` (`20` bugs, `12` CVEs, `15` confirmed, `13` fixed) and live TFHE UBSan detection.
- `results/runs/reproduction_report.md`, `results/runs/fig8_bug_timeline.svg`, and `results/runs/fig9_coverage_trends.svg` are generated without errors.

### Mapping Paper Claims to Artifact Scripts

| Paper Claim / Table / Figure | Command | Output |
| --- | --- | --- |
| **RQ1** (Tables 1–2, Fig. 8) | `python3 experiments/run_rq1_bugs.py` | `results/runs/rq1_bugs.json`, `results/runs/fig8_bug_timeline.svg` |
| **RQ2** (Table 4: SIC/VIC mutation strategies) | `python3 experiments/run_rq2_valid_inputs.py --sic-limit 10000 --max-seconds 86400` | `results/runs/rq2_valid_inputs.json` |
| **RQ2 & RQ3** (Tables 5–6, Fig. 9: 5-tool comparison) | `python3 experiments/run_rq3_coverage.py --seconds 86400 --reps 30 --workers 4` | `results/runs/rq3_coverage.json`, `results/runs/fig9_coverage_trends.svg` |
| **Section 7** (Tables 7–9: Threshold, mutator & seed ablations) | `python3 experiments/run_ablations.py --seconds 43200 --workers 4` | `results/runs/ablations.json` |
| **Report & Archived Paper Tables** | `python3 experiments/analyze_results.py --paper-reference` | `results/runs/reproduction_report.md`, `results/runs/paper_reference_tables.md` |

## 5. Reproducibility Notes & Troubleshooting

- **Stochasticity & Platform Differences**: LibFuzzer's `ft:` coverage counter tracks compiler-emitted basic-block PCs and edge hit-count buckets. Absolute `ft:` values naturally vary across compiler versions (e.g., Clang 18 vs. Clang 23), CPU architectures (`x86_64` vs. `arm64`), and random seeds. Use `--reps >= 3` (or `30` for full paper parity) to evaluate statistical significance via the Mann-Whitney U test and Vargha-Delaney $A_{12}$ effect size in `experiments/analyze_results.py`.
- **macOS `libFuzzer` not found**: AppleClang does not ship `libclang_rt.fuzzer`. Install Homebrew LLVM (`brew install llvm`) and let `scripts/build_eidolon.sh` auto-detect `/opt/homebrew/opt/llvm/bin/clang++`.
- **LeakSanitizer on macOS**: AddressSanitizer leak detection is unsupported on some macOS versions; experiment scripts set `ASAN_OPTIONS=detect_leaks=0` automatically.
- **OpenFHE BinFHE (`OpenFHE/TFHE`) iteration latency**: Deep boolean circuits invoke many GINX bootstrapping operations; `run_rq3_coverage.py` sets `-timeout=120` so valid deep evaluations are not prematurely flagged as timeouts.
