# Eidolon

**[Paper (FSE 2026)](https://doi.org/10.1145/3808109) · [Guide](ARTIFACT.md) · [Data](DATA_AVAILABILITY.md) · [Cite](#citation)**

Eidolon is a noise-aware fuzzer for fully homomorphic encryption (FHE) libraries. It checks whether equivalent expressions produce consistent results on encrypted data and compares them with a plaintext calculation.

[![Eidolon workflow from Figure 5 of the FSE 2026 paper](docs/assets/eidolon_workflow.png)](docs/assets/eidolon_workflow.png)

## Explore the results

- **Table 1** · The paper reports 20 findings across four libraries. See the [disclosure policy](SECURITY.md).
- **Tables 2–9** · Browse the [published values](experiments/paper_baseline_tables.json), including valid input counts, coverage and ablation results.
- **Figure 9** · Open the [45 plotted endpoints](docs/figure9_endpoints.csv) for OpenFHE, SEAL and HElib. The CSV contains one row per panel.

The repository includes published summaries and a later implementation. Original per-trial logs are unavailable in this checkout. See [data sources and limits](DATA_AVAILABILITY.md).

<details>
<summary>Check the tables offline (Python 3)</summary>

From the repository root, run

```sh
python3 docs/check_publication.py
```

The check compares printed ratios and figure totals with the archived tables. It lists known differences. A successful exit means the archived values still match the reviewed snapshot. It cannot verify the original trials.

</details>

## Reference

<details>
<summary>Library versions in the paper</summary>

| Library | Version | Schemes Tested | Repository Tag |
| --- | --- | --- | --- |
| **OpenFHE** | `1.2.1` | BFV, BGV, CKKS, TFHE (BinFHE) | `openfheorg/openfhe-development@v1.2.1` |
| **Microsoft SEAL** | `4.1.2` | BFV, BGV, CKKS | `microsoft/SEAL@v4.1.2` |
| **HElib** | `2.3.0` | BGV, CKKS | `homenc/HElib@v2.3.0` |
| **TFHE** | `1.0.1` | TFHE | `tfhe/tfhe@v1.0.1` |

</details>

<details>
<summary>Setup and configuration</summary>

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

Candidate inconsistencies are logged to `crashes_<library>_<mode>.log`.

### Environment Variables

| Variable | Current default | Description |
| --- | --- | --- |
| `FUZZ_LIB` | *(required)* | Target FHE library: `OpenFHE`, `SEAL`, `HElib` (or `HELib`), `TFHE` |
| `FUZZ_MODE` | *(required)* | Target scheme: `BFV`, `BGV`, `CKKS`, `TFHE` |
| `EIDOLON_MUTATOR` | `noise_aware` | Mutation strategy: `noise_aware`, `only_high_noise`, `only_low_noise`, `coverage`/`default`, `random` |
| `TAU_LOW_RATIO` | `0.10` | Lower noise budget threshold ratio $\tau_{\text{low}} / \eta_0$ (e.g., `0.03`, `0.05`, `0.10` for Table 7) |
| `TAU_HIGH_RATIO` | `0.80` | Upper noise budget threshold ratio $\tau_{\text{high}} / \eta_0$ |
| `SIC_LIMIT` | `0` (unlimited) | Stop cleanly after $N$ supported inputs and flush stats (e.g., `10000` for Table 4) |
| `EIDOLON_STATS_FILE` | *(unset)* | Path to write JSON metrics (`sic`, `vic`, `valid_ratio_pct`, `raw_mismatches`, `confirmed_bugs`) |
| `EIDOLON_REEXEC_DEDUP` | `1` | Re-execute once on mismatch to filter stochastic noise failures (`1` = enabled, `0` = disabled) |

</details>

## Citation

[**Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation**](https://doi.org/10.1145/3808109)

Zhensheng Xian, Zhen Yan, Yuanliang Chen, Xuelian Cao, Fuchen Ma, Dalong Shi and Yu Jiang. *Proceedings of the ACM on Software Engineering*, 3 (FSE), Article FSE102, 2026.

<details>
<summary>BibTeX</summary>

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

</details>

[MIT license](LICENSE) · [Citation file](CITATION.cff) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
