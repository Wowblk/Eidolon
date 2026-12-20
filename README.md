# Eidolon

[![FSE 2026](https://img.shields.io/badge/FSE-2026-blue.svg)](https://doi.org/10.1145/3808109)
[![DOI](https://img.shields.io/badge/DOI-10.1145%2F3808109-informational.svg)](https://doi.org/10.1145/3808109)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://github.com/Wowblk/Eidolon/actions/workflows/ci.yml/badge.svg)](https://github.com/Wowblk/Eidolon/actions/workflows/ci.yml)

**Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**

*Zhensheng Xian, Zhen Yan, Yuanliang Chen, Xuelian Cao, Fuchen Ma, Dalong Shi, and Yu Jiang*  
*Proc. ACM Softw. Eng., Vol. 3, No. FSE, Article FSE102 (July 2026), 22 pages*  
DOI: [10.1145/3808109](https://doi.org/10.1145/3808109)

---

## Overview

<p align="center">
  <img src="docs/assets/eidolon_workflow.svg" alt="Eidolon Noise-Aware Fuzzing Workflow" width="100%"/>
</p>

Eidolon is a noise-aware fuzzing framework built on LibFuzzer for systematically uncovering crashes, memory-safety defects, undefined behaviors, and silent correctness bugs in Fully Homomorphic Encryption (FHE) libraries.

Eidolon addresses two core challenges in FHE testing:

1. **Noise-Aware Exploration**: Uses the ciphertext's residual noise budget $\eta$ relative to its fresh initial noise $\eta_0$ (with thresholds $\tau_{\text{low}} = 0.1 \cdot \eta_0$ and $\tau_{\text{high}} = 0.8 \cdot \eta_0$) to switch dynamically between a **High-Noise Mutator** (pushing into deeper, higher-degree computations) and a **Low-Noise Mutator** (performing fine-grained boundary exploration without triggering noise overflow).
2. **Equivalence Expression Transformation Oracle**: Transforms each arithmetic expression into mathematically equivalent but structurally distinct variants (**Standard**, **Horner**, and **Factored** forms) and compares their decrypted homomorphic outputs against each other and against a native plaintext baseline, with re-execution deduplication to separate deterministic implementation flaws from stochastic noise failures.

Across **OpenFHE v1.2.1**, **Microsoft SEAL v4.1.2**, **HElib v2.3.0**, and **TFHE v1.0.1**, Eidolon discovered **20 previously unknown bugs** (**15 confirmed**, **13 fixed**, and **12 assigned CVE identifiers**) and achieved **28.7%**, **45.5%**, **75.6%**, and **37.6%** higher final code coverage than CLFuzz, Cryptofuzz, CDF, and Peach, respectively.

---

## Target FHE Libraries (Tested Versions)

To reproduce the bugs and evaluation reported in the paper, build the exact library versions evaluated in Section 5:

| Library | Version | Schemes Tested | Repository Tag |
| --- | --- | --- | --- |
| **OpenFHE** | `1.2.1` | BFV, BGV, CKKS, TFHE (BinFHE) | `openfheorg/openfhe-development@v1.2.1` |
| **Microsoft SEAL** | `4.1.2` | BFV, BGV, CKKS | `microsoft/SEAL@v4.1.2` |
| **HElib** | `2.3.0` | BGV, CKKS | `homenc/HElib@v2.3.0` |
| **TFHE** | `1.0.1` | TFHE | `tfhe/tfhe@v1.0.1` |

---

## Quick Start (Docker, macOS & Linux)

### Option A: Docker (Recommended on Linux)

Build the self-contained Ubuntu 24.04 image with all four exact paper FHE libraries, `Eidolon`, and all four baseline harnesses:

```bash
docker build -t eidolon:fse2026 .
docker run --rm -v "$(pwd)/results:/workspace/Eidolon/results" eidolon:fse2026
```

See [`ARTIFACT.md`](ARTIFACT.md) for resource requirements and full artifact evaluation instructions.

### Option B: Native Build Prerequisites

- **macOS (Apple Silicon / Intel)**:
  ```bash
  brew install llvm cmake gmp ntl cereal
  ```
  *(Note: AppleClang does not bundle `libFuzzer`; Homebrew LLVM provides `clang++` with `-fsanitize=fuzzer,address,undefined`.)*
- **Ubuntu / Debian Linux**:
  ```bash
  sudo apt-get update && sudo apt-get install -y clang cmake build-essential libgmp-dev libntl-dev libcereal-dev python3 curl
  ```

### 1. Build the Four Target FHE Libraries

The helper script downloads the exact paper release tags and compiles them into `third_party/install/` with ASan, UBSan, and LibFuzzer coverage instrumentation:

```bash
bash scripts/build_deps.sh
```

### 2. Build Eidolon & Baseline Comparison Harnesses

This builds `build/Eidolon` together with all four FHE baseline harnesses (`build/BaselineCLFuzz`, `build/BaselineCryptofuzz`, `build/BaselineCDF`, `build/BaselinePeach`):

```bash
bash scripts/build_eidolon.sh
```

### 3. Run Fuzzing

```bash
# Example: fuzz Microsoft SEAL in BFV mode with initial integer seed corpus
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/Eidolon seeds/integer/

# Example: fuzz OpenFHE in CKKS mode
FUZZ_LIB=OpenFHE FUZZ_MODE=CKKS ./build/Eidolon seeds/real/

# Example: fuzz HElib in BGV mode
FUZZ_LIB=HElib FUZZ_MODE=BGV ./build/Eidolon seeds/integer/

# Example: fuzz OpenFHE in TFHE (BinFHE boolean logic) mode
FUZZ_LIB=OpenFHE FUZZ_MODE=TFHE ./build/Eidolon seeds/boolean/

# Example: fuzz TFHE v1.0.1
FUZZ_LIB=TFHE FUZZ_MODE=TFHE ./build/Eidolon seeds/integer/
```

Confirmed oracle inconsistencies are logged to `crashes_<library>_<mode>.log`.

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `FUZZ_LIB` | *(required)* | Target FHE library: `OpenFHE`, `SEAL`, `HElib` (or `HELib`), `TFHE` |
| `FUZZ_MODE` | *(required)* | Target scheme: `BFV`, `BGV`, `CKKS`, `TFHE` |
| `EIDOLON_MUTATOR` | `noise_aware` | Mutation strategy: `noise_aware`, `only_high_noise`, `only_low_noise`, `coverage`/`default`, `random` |
| `TAU_LOW_RATIO` | `0.10` | Lower noise budget threshold ratio $\tau_{\text{low}} / \eta_0$ (e.g., `0.03`, `0.05`, `0.10` for Table 7) |
| `TAU_HIGH_RATIO` | `0.80` | Upper noise budget threshold ratio $\tau_{\text{high}} / \eta_0$ |
| `SIC_LIMIT` | `0` (unlimited) | Stop cleanly after $N$ supported inputs and flush stats (e.g., `10000` for Table 4) |
| `EIDOLON_STATS_FILE` | *(unset)* | Path to write JSON metrics (`sic`, `vic`, `valid_ratio_pct`, `raw_mismatches`, `confirmed_bugs`) |
| `EIDOLON_REEXEC_DEDUP` | `1` | Re-execute once on mismatch to filter stochastic noise failures (`1` = enabled, `0` = disabled) |

---

## Reproducing Paper Experiments

All experiment scripts live in [`experiments/`](experiments/) and run the real `./build/Eidolon` binary directly (using Python 3 standard library only—no extra Python packages required).

### Fast End-to-End Verification (`--quick`, ~2–3 minutes)

Runs RQ1 bug catalog + live TFHE UBSan check, RQ2 valid-input strategy comparison, RQ3 9-target coverage collection, and Section 7 ablations (Tables 7, 8, 9), then compiles a Markdown report and SVG plots under `results/runs/`:

```bash
bash experiments/run_all.sh --quick
```

### Full 24-Hour Paper Configuration (`--full`)

Runs the full paper budgets (`SIC_LIMIT=10000` for RQ2, 24h per library/scheme for RQ3, 12h/24h for Section 7 ablations):

```bash
bash experiments/run_all.sh --full
```

### Individual Experiment Scripts

| Paper Section | Script | What It Measures |
| --- | --- | --- |
| **RQ1** (Tables 1–3, Fig. 8) | `python3 experiments/run_rq1_bugs.py` | Verifies all 20 Table 1 bug reports + runs live TFHE UBSan verification |
| **RQ2** (Tables 4–5) | `python3 experiments/run_rq2_valid_inputs.py` | Measures `SIC` / `VIC` across `random`, `coverage`, and `noise_aware` mutators |
| **RQ3 & Table 5** (Tables 5–6, Fig. 9) | `python3 experiments/run_rq3_coverage.py` | Runs all 5 tools (`Eidolon`, `CLFuzz`, `Cryptofuzz`, `CDF`, `Peach`) across all 9 library-scheme pairs, collecting time-series `ft:` coverage & valid input ratios |
| **Section 7** (Tables 7–9) | `python3 experiments/run_ablations.py` | Runs $\tau_{\text{low}}$ sensitivity (`3%`/`5%`/`10%`), mutator ablation, and seed-corpus ablation |
| **Analysis & Plots** | `python3 experiments/analyze_results.py` | Computes Mann-Whitney U $p$-values, Vargha-Delaney $A_{12}$, Markdown summary, and SVG plots |

---

## Discovered Bugs (Paper Table 1)

Full structured bug reports with root causes, affected locations, and upstream issue/PR links are archived in [`bug_reports/`](bug_reports/) (index: [`bug_reports/README.md`](bug_reports/README.md), machine-readable: [`bug_reports/bugs.json`](bug_reports/bugs.json)).

| # | Library | Bug Description | ID | Status | Time to Find |
| --- | --- | --- | --- | --- | --- |
| **#1** | OpenFHE | Integer overflow when $(2^{\text{scaleModSize}} \cdot i)$ equals $2^{63}$ due to incorrect comparison operators. | [`CVE-2024-50669`](bug_reports/openfhe/BUG01_CVE-2024-50669.md) | Fixed | 73,800.76s |
| **#2** | OpenFHE | Signed integer overflow when computing modular exponentiation. | [`CVE-2025-28193`](bug_reports/openfhe/BUG02_CVE-2025-28193.md) | Fixed | 10,125.60s |
| **#3** | OpenFHE | Segmentation fault in BINFHE Decrypt function due to missing null pointer validation. | [`CVE-2025-28182`](bug_reports/openfhe/BUG03_CVE-2025-28182.md) | Fixed | 789.34s |
| **#4** | OpenFHE | SIGSEGV in BINFHE EvalSign function due to missing null pointer validation. | [`CVE-2025-28183`](bug_reports/openfhe/BUG04_CVE-2025-28183.md) | Fixed | 1,345.90s |
| **#5** | OpenFHE | SIGSEGV in BINFHE BTKeyGen function due to missing null pointer validation. | [`CVE-2025-28186`](bug_reports/openfhe/BUG05_CVE-2025-28186.md) | Fixed | 3,612.45s |
| **#6** | OpenFHE | SIGSEGV in BINFHE EvalNOT function due to missing null pointer validation. | [`CVE-2025-28190`](bug_reports/openfhe/BUG06_CVE-2025-28190.md) | Fixed | 5,423.89s |
| **#7** | OpenFHE | SIGSEGV in BINFHE EvalDecomp function due to missing null pointer validation. | [`CVE-2025-28189`](bug_reports/openfhe/BUG07_CVE-2025-28189.md) | Fixed | 8,310.22s |
| **#8** | OpenFHE | SIGSEGV in BINFHE EvalBinGate function due to missing null pointer validation. | [`CVE-2025-28184`](bug_reports/openfhe/BUG08_CVE-2025-28184.md) | Fixed | 23,410.92s |
| **#9** | OpenFHE | SIGSEGV in BINFHE EvalFloor function due to missing null pointer validation. | [`CVE-2025-28187`](bug_reports/openfhe/BUG09_CVE-2025-28187.md) | Fixed | 61,920.21s |
| **#10** | OpenFHE | SIGSEGV in BINFHE EvalFunc function due to missing null pointer validation. | [`CVE-2025-28185`](bug_reports/openfhe/BUG10_CVE-2025-28185.md) | Fixed | 82,800.34s |
| **#11** | HElib | Memory leak in BGV mode during Context initialization with bootstrappable configuration. | [`CVE-2025-28196`](bug_reports/helib/BUG11_CVE-2025-28196.md) | Confirmed | 1,876.21s |
| **#12** | HElib | Heap-buffer-overflow in BGV mode in context initialization with bootstrappable configuration. | [`CVE-2025-28195`](bug_reports/helib/BUG12_CVE-2025-28195.md) | Confirmed | 2,450.67s |
| **#13** | HElib | Segmentation fault in HElib logging due to null pointer reference binding in ostream. | [`BUG#521`](bug_reports/helib/BUG13_HElib-521.md) | Reported | 48,600.45s |
| **#14** | SEAL | Invalid reference initialization in IterTuple construction due to missing appropriate constructor. | [`BUG#719`](bug_reports/seal/BUG14_SEAL-719.md) | Fixed | Compilation |
| **#15** | SEAL | Undefined behavior in CKKS scheme due to infinity value conversion to int type. | [`BUG#732-1`](bug_reports/seal/BUG15_SEAL-732-1.md) | Fixed | 15,102.15s |
| **#16** | SEAL | Undefined behavior in CKKS scheme due to infinity value conversion to unsigned long type. | [`BUG#732-2`](bug_reports/seal/BUG16_SEAL-732-2.md) | Fixed | 35,280.84s |
| **#17** | TFHE | Signed integer overflow in `lweSymEncryptWithExternalNoise` when computing `Torus32`. | [`BUG#271-1`](bug_reports/tfhe/BUG17_TFHE-271-1.md) | Reported | 512.87s |
| **#18** | TFHE | Signed integer overflow in `lweCreateKeySwitchKey`, which exceeds `int32_t` range. | [`BUG#271-2`](bug_reports/tfhe/BUG18_TFHE-271-2.md) | Reported | 1,024.55s |
| **#19** | TFHE | Signed integer overflow in `tGswAddMuIntH`, which exceeds `int32_t` range. | [`BUG#271-3`](bug_reports/tfhe/BUG19_TFHE-271-3.md) | Reported | 182.45s |
| **#20** | TFHE | A heap buffer overflow occurs in `lweCopy` function. | [`BUG#271-4`](bug_reports/tfhe/BUG20_TFHE-271-4.md) | Reported | 345.12s |

---

## Repository Structure

```text
Eidolon/
├── Dockerfile                   # Reproducible Ubuntu 24.04 + Clang container image
├── ARTIFACT.md                  # Artifact evaluation, resource requirements & troubleshooting
├── SECURITY.md                  # Responsible disclosure summary & safe usage policy
├── CITATION.cff                 # Machine-readable GitHub citation metadata
├── .github/workflows/ci.yml     # Automated artifact integrity CI
├── docs/assets/                 # Architecture workflow diagram (eidolon_workflow.svg)
├── CMakeLists.txt               # Cross-platform build (macOS Homebrew LLVM & Linux Clang)
├── fuzz_main.cpp                # LibFuzzer entry point & noise-aware custom mutator
├── driver.{h,cpp}               # Equivalence Expression oracle, re-exec dedup, SIC/VIC metrics
├── feedback.h                   # Residual/initial noise budget & statistics context
├── fhe_executor.{h,cpp}         # Unified FHE execution dispatcher
├── native_executor.{h,cpp}      # Native plaintext baseline evaluator
├── utils.{h,cpp}                # Polynomial utilities
├── libraries/                   # Library-specific adapters
│   ├── openfhe/                 # OpenFHE v1.2.1 adapter (BFV, BGV, CKKS, BinFHE)
│   ├── seal/                    # Microsoft SEAL v4.1.2 adapter (BFV, BGV, CKKS)
│   ├── helib/                   # HElib v2.3.0 adapter (BGV, CKKS)
│   └── tfhe/                    # TFHE v1.0.1 adapter
├── baselines/                   # FHE adaptation harnesses for all 4 baseline fuzzers
│   ├── common/                  # Shared FHE API execution & SIC/VIC stats engine
│   ├── clfuzz/                  # Semantic-aware API fuzzer harness (BaselineCLFuzz)
│   ├── cryptofuzz/              # Datasource differential fuzzer harness (BaselineCryptofuzz)
│   ├── cdf/                     # Stateless differential fuzzer harness (BaselineCDF)
│   └── peach/                   # Peach Pit XML grammar (fhe_grammar.xml) & BaselinePeach
├── seeds/                       # Initial seed corpus & generator (integer, real, boolean)
├── bug_reports/                 # Complete Table 1 bug reports (#1 - #20) & bugs.json
├── experiments/                 # Runnable RQ1/RQ2/RQ3 & Section 7 ablation scripts + analysis
└── scripts/                     # Automated dependency & binary build scripts
```

---

## Artifact Availability & Responsible Disclosure

- **Permanent Artifact**: This repository supersedes the temporary double-blind `anonymous.4open.science` link from Section 10 of the paper. See [`ARTIFACT.md`](ARTIFACT.md) for hardware/time budgets, Docker/native reproduction checklists, and troubleshooting.
- **Responsible Disclosure**: All 20 bugs in Table 1 were responsibly reported to the respective upstream maintainers prior to publication. See [`SECURITY.md`](SECURITY.md) for disclosure status and safe-handling guidance.

---

## Citation

```bibtex
@article{xian2026eidolon,
  author  = {Xian, Zhensheng and Yan, Zhen and Chen, Yuanliang and Cao, Xuelian and Ma, Fuchen and Shi, Dalong and Jiang, Yu},
  title   = {Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation},
  journal = {Proceedings of the ACM on Software Engineering},
  volume  = {3},
  number  = {FSE},
  articleno = {FSE102},
  pages   = {1--22},
  year    = {2026},
  month   = jul,
  doi     = {10.1145/3808109}
}
```

## License

This project is released under the [MIT License](LICENSE).
