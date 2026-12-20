# Baseline Fuzzer Harnesses for FHE Libraries

This directory provides FHE adaptation harnesses for the four baseline fuzzing tools evaluated in Section 6 of the Eidolon (FSE 2026) paper so that all five tools (`Eidolon`, `CLFuzz`, `Cryptofuzz`, `CDF`, and `Peach`) can be built against the **exact same instrumented FHE library binaries** (`OpenFHE v1.2.1`, `SEAL v4.1.2`, `HElib v2.3.0`, `TFHE v1.0.1`) and evaluated under identical LibFuzzer `ft:` coverage and `VIC`/`SIC` valid-input definitions.

| Baseline | Upstream Reference | Harness Binary | Core Mechanism (Paper Sections 3 & 6) |
| --- | --- | --- | --- |
| **CLFuzz** | [THU-WingTecher/CLFuzz](https://github.com/THU-WingTecher/CLFuzz) (TOSEM '23) | `build/BaselineCLFuzz` | Semantic-aware API signature & modulus-bound mutator over structured FHE API call sequences; no expression tree construction, no noise feedback, no equivalence oracle. |
| **Cryptofuzz** | [MozillaSecurity/cryptofuzz](https://github.com/MozillaSecurity/cryptofuzz) | `build/BaselineCryptofuzz` | `Datasource`-style byte-stream deserialization + default coverage-guided LibFuzzer mutation + single-op algebraic differential checking; no FHE semantics or noise awareness. |
| **CDF** | [kudelskisecurity/cdf](https://github.com/kudelskisecurity/cdf) (Black Hat '17) | `build/BaselineCDF` | Unconstrained differential cryptographic API fuzzing with random parameter/chain generation; lacks noise management and coverage-guided expression evolution. |
| **Peach** | [MozillaSecurity/peach](https://github.com/MozillaSecurity/peach) | `build/BaselinePeach` | Grammar-based generation/mutation parsed from the Peach Pit XML specification (`peach/fhe_grammar.xml`); produces syntactically valid FHE inputs without noise-budget feedback. |

## Building & Running

All baseline binaries are built automatically alongside `Eidolon` via:

```bash
bash scripts/build_eidolon.sh
```

Run any baseline directly with the same environment interface as Eidolon:

```bash
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCLFuzz seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCryptofuzz seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselineCDF seeds/integer/ -max_total_time=30
FUZZ_LIB=SEAL FUZZ_MODE=BFV ./build/BaselinePeach seeds/integer/ -max_total_time=30
```

Or run the full 5-tool comparison across all libraries and schemes via `experiments/run_all.sh`.
