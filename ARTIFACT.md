# Artifact Evaluation & Reproduction Guide

This guide accompanies the FSE 2026 paper:

> **Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**  
> Proc. ACM Softw. Eng., Vol. 3, No. FSE, Article FSE102 (July 2026). DOI: [10.1145/3808109](https://doi.org/10.1145/3808109)

## 1. Resource Requirements

| Stage | Recommended CPU / RAM | Disk | Wall-Clock Time |
| --- | --- | --- | --- |
| Build 4 FHE libraries + 5 binaries (`scripts/build_deps.sh` & `build_eidolon.sh`) | 4+ cores, 8 GB RAM | ~4 GB | ~5–10 min |
| Quick end-to-end verification (`experiments/run_all.sh --quick`) | 4+ cores, 8 GB RAM | <100 MB | ~3–5 min |
| Full paper evaluation (`experiments/run_all.sh --full`, 24h × 30 reps) | Multi-core Linux server, 32+ GB RAM | ~20 GB | 24h per parallel batch |

## 2. Option A: Docker Reproduction (Recommended on Linux / x86_64)

```bash
docker build -t eidolon:fse2026 .
docker run --rm -v "$(pwd)/results:/workspace/Eidolon/results" eidolon:fse2026
```

To enter an interactive shell inside the built container:

```bash
docker run --rm -it eidolon:fse2026 bash
```

## 3. Option B: Native Reproduction (macOS arm64/x86_64 & Ubuntu/Debian)

```bash
# 1. Install system dependencies (see README.md for brew/apt commands)
# 2. Download & compile exact paper versions (OpenFHE v1.2.1, SEAL v4.1.2, HElib v2.3.0, TFHE v1.0.1)
bash scripts/build_deps.sh

# 3. Compile Eidolon and the 4 baseline comparison harnesses
bash scripts/build_eidolon.sh

# 4. Run end-to-end verification
bash experiments/run_all.sh --quick
```

## 4. Mapping Paper Claims to Artifact Scripts

| Paper Claim / Artifact | Command | Output |
| --- | --- | --- |
| **RQ1** (Tables 1–2, Fig. 8) | `python3 experiments/run_rq1_bugs.py` | `results/runs/rq1_bugs.json`, `results/runs/fig8_bug_timeline.svg` |
| **RQ2** (Table 4: SIC/VIC strategies) | `python3 experiments/run_rq2_valid_inputs.py --sic-limit 10000 --max-seconds 86400` | `results/runs/rq2_valid_inputs.json` |
| **RQ2/RQ3** (Tables 5–6, Fig. 9: 5-tool comparison) | `python3 experiments/run_rq3_coverage.py --seconds 86400 --reps 30 --workers 4` | `results/runs/rq3_coverage.json`, `results/runs/fig9_coverage_trends.svg` |
| **Section 7** (Tables 7–9: Ablations) | `python3 experiments/run_ablations.py --seconds 43200 --workers 4` | `results/runs/ablations.json` |
| **Report & Published Reference Tables** | `python3 experiments/analyze_results.py --paper-reference` | `results/runs/reproduction_report.md`, `results/runs/paper_reference_tables.md` |

## 5. Notes on Stochasticity & Platform Differences

LibFuzzer's `ft:` coverage counter tracks compiler-emitted basic-block PCs and edge hit-count buckets. Consequently, exact absolute `ft:` counts vary slightly across compiler versions (e.g., Clang 18 vs Clang 23), CPU architectures (x86_64 vs arm64), and random seeds. Use `--reps >= 3` (or `30` for full paper parity) to evaluate statistical significance via the built-in Mann-Whitney U test and Vargha-Delaney $A_{12}$ effect size in `experiments/analyze_results.py`.
