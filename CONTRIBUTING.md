# Contributing to Eidolon

Thanks for your interest in contributing. Eidolon is a research artifact for the FSE 2026 paper on noise-aware fuzzing of FHE libraries; contributions that keep the artifact buildable, the experiments reproducible, and the bug archive accurate are welcome.

This document covers code, experiment, and bug-report contributions. For corrections to the published paper data (tables, figures, transcription), see [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md). For security-sensitive reports, follow [`.github/SECURITY.md`](.github/SECURITY.md).

## Setting up the build

Install the platform prerequisites listed in the [README](README.md) (Homebrew LLVM, CMake, GMP, NTL, cereal on macOS; `clang cmake build-essential libgmp-dev libntl-dev libcereal-dev python3` on Ubuntu/Debian). Then, from the repository root:

```bash
bash scripts/build_deps.sh      # downloads and builds the four pinned FHE libraries into third_party/install/
bash scripts/build_eidolon.sh   # builds build/Eidolon and the four baseline harnesses
```

`build_deps.sh` compiles OpenFHE v1.2.1, SEAL v4.1.2, HElib v2.3.0, and TFHE v1.0.1 with ASan, UBSan, and libFuzzer coverage instrumentation, matching the paper configuration. On Linux you can skip the native setup entirely and use the Docker image (`docker build -t eidolon:fse2026 .`); see [`docs/ARTIFACT.md`](docs/ARTIFACT.md).

## Running the experiments

The experiment drivers live in `experiments/` and assume the binaries from step 2 exist:

```bash
python3 experiments/run_rq1_bugs.py           # Table 1-3 verification against bug_reports/bugs.json
python3 experiments/run_rq2_valid_inputs.py   # valid-input strategy study
python3 experiments/run_rq3_coverage.py       # coverage study
python3 experiments/run_ablations.py          # mutator ablations
bash experiments/run_all.sh --quick           # fast end-to-end check of all five tools
```

Each script documents its paper section in its module docstring. To fuzz directly, use the `FUZZ_LIB` / `FUZZ_MODE` environment variables described in the README, e.g. `FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/Eidolon seeds/integer/`.

## Running the bug PoC suite

Every Table 1 bug has a minimal reproducer under `bug_reports/<library>/poc/`, pinned to the vulnerable library version and built with the same sanitizer stack as Eidolon (`-fsanitize=address,undefined,signed-integer-overflow`). Build and run all PoCs for a library via its `poc/build.sh`:

```bash
bash bug_reports/openfhe/poc/build.sh --run
bash bug_reports/helib/poc/build.sh  --run
bash bug_reports/seal/poc/build.sh   --run
bash bug_reports/tfhe/poc/build.sh   --run
```

These scripts reuse the library builds in `third_party/install/`, so run `scripts/build_deps.sh` first.

## Coding style

Match the code that is already there. The C++ core (`fuzz_main.cpp`, `fhe_executor.cpp`, `driver.cpp`, ...) is C++17 built with Clang and the sanitizer stack above; keep new code warning-clean under those flags. The Python scripts are standard-library-only Python 3 and are syntax-checked in CI with `py_compile`. Do not add a new third-party dependency — C++ or Python — without opening an issue to discuss it first; the artifact's value depends on a small, pinned dependency set.

## Reporting a new bug in an FHE library

If you find a new defect in OpenFHE, SEAL, HElib, or TFHE using Eidolon, open an issue with the **FHE library bug** template. The bar for acceptance into the archive is a minimal reproducer following the existing pattern in `bug_reports/<library>/poc/`:

1. A single self-contained `poc_<description>.cpp` that triggers the bug against the pinned library version.
2. Wired into that library's `poc/build.sh` so it compiles and runs with the sanitizer stack.
3. The sanitizer or oracle output that fires (ASan/UBSan report, SIGSEGV, or a decrypted-value mismatch between equivalent expressions).
4. The exact library version, and whether the bug has been reported upstream (link the upstream issue if so).

See `bug_reports/tfhe/BUG20_TFHE-271-4.md` and its `poc/poc_bug20_lwecopy_hbo.cpp` for the expected shape of a complete entry.

## Pull requests

- Keep the diff focused: one change per PR, no drive-by reformatting of unrelated files.
- Use conventional commit messages: `feat|fix|refactor|build|ci|chore|docs|style|perf|test`, e.g. `fix(poc): correct seal bug15 include path`.
- CI must pass. The workflow in `.github/workflows/ci.yml` compiles all Python scripts, syntax-checks the shell scripts, validates `bug_reports/bugs.json` and the paper reference JSON, and runs `scripts/check_publication.py`.
- If you touch experiment code or the bug catalog, run the relevant check locally first (`python3 experiments/run_rq1_bugs.py`, the affected `poc/build.sh --run`, or `bash experiments/run_all.sh --quick`) and say what you ran in the PR description.
- Changes that alter the Table 1 bug data (`bug_reports/bugs.json`, the `BUG*.md` reports, or the published reference tables) need explicit justification in the PR description.
