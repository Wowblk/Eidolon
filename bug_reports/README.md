# Bug Reports Discovered by Eidolon (Table 1)

This directory contains the complete, structured bug report archive corresponding 1-to-1 with **Table 1** of the FSE 2026 paper:

> Zhensheng Xian, Zhen Yan, Yuanliang Chen, Xuelian Cao, Fuchen Ma, Dalong Shi, and Yu Jiang. 2026.
> *Eidolon: Perform Noise-Aware Fuzzing on FHE Libraries via Equivalence Expression Transformation.*
> Proc. ACM Softw. Eng. 3, FSE, Article FSE102 (July 2026), 22 pages. https://doi.org/10.1145/3808109

In total, Eidolon uncovered **20 previously unknown bugs** across four widely used FHE libraries (**10** in OpenFHE v1.2.1, **3** in HElib v2.3.0, **3** in Microsoft SEAL v4.1.2, and **4** in TFHE v1.0.1), of which **15** are confirmed, **13** have been fixed, and **12** have been assigned CVE identifiers.

## Summary Table (Exact Match to Paper Table 1)

| # | Library | Bug Description | ID | Bug Status | Time to Find | Report |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | OpenFHE | Integer overflow when $(2^{\text{scaleModSize}} \cdot i)$ equals $2^{63}$ due to incorrect comparison operators. | `CVE-2024-50669` | Fixed | 73,800.76s | [BUG01](openfhe/BUG01_CVE-2024-50669.md) |
| 2 | OpenFHE | Signed integer overflow when computing modular exponentiation. | `CVE-2025-28193` | Fixed | 10,125.60s | [BUG02](openfhe/BUG02_CVE-2025-28193.md) |
| 3 | OpenFHE | Segmentation fault in BINFHE Decrypt function due to missing null pointer validation. | `CVE-2025-28182` | Fixed | 789.34s | [BUG03](openfhe/BUG03_CVE-2025-28182.md) |
| 4 | OpenFHE | SIGSEGV in BINFHE EvalSign function due to missing null pointer validation. | `CVE-2025-28183` | Fixed | 1,345.90s | [BUG04](openfhe/BUG04_CVE-2025-28183.md) |
| 5 | OpenFHE | SIGSEGV in BINFHE BTKeyGen function due to missing null pointer validation. | `CVE-2025-28186` | Fixed | 3,612.45s | [BUG05](openfhe/BUG05_CVE-2025-28186.md) |
| 6 | OpenFHE | SIGSEGV in BINFHE EvalNOT function due to missing null pointer validation. | `CVE-2025-28190` | Fixed | 5,423.89s | [BUG06](openfhe/BUG06_CVE-2025-28190.md) |
| 7 | OpenFHE | SIGSEGV in BINFHE EvalDecomp function due to missing null pointer validation. | `CVE-2025-28189` | Fixed | 8,310.22s | [BUG07](openfhe/BUG07_CVE-2025-28189.md) |
| 8 | OpenFHE | SIGSEGV in BINFHE EvalBinGate function due to missing null pointer validation. | `CVE-2025-28184` | Fixed | 23,410.92s | [BUG08](openfhe/BUG08_CVE-2025-28184.md) |
| 9 | OpenFHE | SIGSEGV in BINFHE EvalFloor function due to missing null pointer validation. | `CVE-2025-28187` | Fixed | 61,920.21s | [BUG09](openfhe/BUG09_CVE-2025-28187.md) |
| 10 | OpenFHE | SIGSEGV in BINFHE EvalFunc function due to missing null pointer validation. | `CVE-2025-28185` | Fixed | 82,800.34s | [BUG10](openfhe/BUG10_CVE-2025-28185.md) |
| 11 | HElib | Memory leak in BGV mode during Context initialization with bootstrappable configuration. | `CVE-2025-28196` | Confirmed | 1,876.21s | [BUG11](helib/BUG11_CVE-2025-28196.md) |
| 12 | HElib | Heap-buffer-overflow in BGV mode in context initialization with bootstrappable configuration. | `CVE-2025-28195` | Confirmed | 2,450.67s | [BUG12](helib/BUG12_CVE-2025-28195.md) |
| 13 | HElib | Segmentation fault in HElib logging due to null pointer reference binding in ostream. | `BUG#521` | Reported | 48,600.45s | [BUG13](helib/BUG13_HElib-521.md) |
| 14 | SEAL | Invalid reference initialization in IterTuple construction due to missing appropriate constructor. | `BUG#719` | Fixed | Compilation | [BUG14](seal/BUG14_SEAL-719.md) |
| 15 | SEAL | Undefined behavior in CKKS scheme due to infinity value conversion to int type. | `BUG#732-1` | Fixed | 15,102.15s | [BUG15](seal/BUG15_SEAL-732-1.md) |
| 16 | SEAL | Undefined behavior in CKKS scheme due to infinity value conversion to unsigned long type. | `BUG#732-2` | Fixed | 35,280.84s | [BUG16](seal/BUG16_SEAL-732-2.md) |
| 17 | TFHE | Signed integer overflow in `lweSymEncryptWithExternalNoise` when computing `Torus32`. | `BUG#271-1` | Reported | 512.87s | [BUG17](tfhe/BUG17_TFHE-271-1.md) |
| 18 | TFHE | Signed integer overflow in `lweCreateKeySwitchKey`, which exceeds `int32_t` range. | `BUG#271-2` | Reported | 1,024.55s | [BUG18](tfhe/BUG18_TFHE-271-2.md) |
| 19 | TFHE | Signed integer overflow in `tGswAddMuIntH`, which exceeds `int32_t` range. | `BUG#271-3` | Reported | 182.45s | [BUG19](tfhe/BUG19_TFHE-271-3.md) |
| 20 | TFHE | A heap buffer overflow occurs in `lweCopy` function. | `BUG#271-4` | Reported | 345.12s | [BUG20](tfhe/BUG20_TFHE-271-4.md) |

## Machine-Readable Index

See [`bugs.json`](bugs.json) for the structured metadata used by the RQ1 analysis and verification scripts in [`../experiments/`](../experiments/).

## Minimal Reproducers (PoC)

Every bug has a compilable minimal reproducer under `<library>/poc/`, pinned to the exact Table 1 library version and built with the same sanitizer stack as Eidolon (`-fsanitize=address,undefined,signed-integer-overflow`). Build and run all PoCs for a library via its `poc/build.sh`:

```bash
bash bug_reports/openfhe/poc/build.sh --run   # BUG#01-10, OpenFHE v1.2.1
bash bug_reports/helib/poc/build.sh  --run    # BUG#11-13, HElib v2.3.0
bash bug_reports/seal/poc/build.sh   --run    # BUG#14-16, SEAL v4.1.2
bash bug_reports/tfhe/poc/build.sh   --run    # BUG#17-20, TFHE v1.0.1
```

The scripts use the library builds installed by `../scripts/build_deps.sh` into `../third_party/install` and place compiled binaries under `<library>/poc/build/`.

Each reproducer triggers its bug against the vulnerable version:

- **OpenFHE (10):** BUG#01 silently corrupts a CKKS scalar multiply (decrypt of `EvalMult(ct, 1.0)` on `(1,2,3,4)` yields `(-1, ~0, 1, 2)`); BUG#02 trips UBSan signed-integer-overflow at `nbtheory2.cpp:269`; BUG#03–#10 each SIGSEGV on a null-pointer dereference in BinFHE (issue #937).
- **HElib (3):** BUG#11/#12 leak ~63 KB in 5 allocations during bootstrappable BGV context setup (LSan, issues #517/#518); BUG#13 SEGVs in static-init logging (issue #521).
- **SEAL (3):** BUG#14 is a compilation-conformance probe for the IterTuple braced-init defect (issue #719; reproducible with clang 10 + libstdc++, documented in the file); BUG#15/#16 trip UBSan at `ckks.h:512` / `ckks.h:534` on `inf` conversion (issue #732).
- **TFHE (4):** BUG#17–#19 trip UBSan signed-integer-overflow at `lwe-functions.cpp:60`, `lwe-keyswitch-functions.cpp:206`, `tgsw-functions.cpp:122`; BUG#20 trips ASan heap-buffer-overflow in `lweCopy` (issue #271).

Note on scope: BUG#14 (SEAL) is a toolchain-specific compilation defect and BUG#12 (HElib) is an allocator-dependent heap-buffer-overflow; both are preserved verbatim from their upstream MWEs but only partially reproduce on this machine (documented in each file).
