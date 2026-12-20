# Bug #17: BUG#271-1 (TFHE v1.0.1)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#17` |
| **Bug / CVE ID** | `BUG#271-1` |
| **Target Library** | TFHE `v1.0.1` (TFHE) |
| **Status** | **Reported** |
| **Category** | Undefined Behavior / Signed Integer Overflow |
| **Time to Find (Paper)** | 512.87s |
| **Detected By** | Eidolon + UBSan |
| **Detected By Baselines (Table 2)** | CLFuzz, Cryptofuzz, Peach |
| **Affected Location** | `src/libtfhe/lwe-functions.cpp:60:19 (lweSymEncryptWithExternalNoise)` |

## Description (Paper Table 1)

Signed integer overflow in lweSymEncryptWithExternalNoise when computing Torus32.

## Root Cause

In TFHE v1.0.1 (`src/libtfhe/lwe-functions.cpp:60`), `Torus32` is typedef'd as signed `int32_t`. Accumulating `result->b += result->a[i] * key->key[i]` relies on wraparound arithmetic in modular torus space, which is undefined behavior for signed 32-bit integers in C++.

## Code / Diagnostic Context

```cpp
// src/libtfhe/lwe-functions.cpp:60 (TFHE v1.0.1)
result->b += result->a[i]*key->key[i];
// UBSan: runtime error: signed integer overflow: ... cannot be represented in type 'int'
```

## Detection & Verification

Reproduced directly by running `FUZZ_LIB=TFHE FUZZ_MODE=TFHE ./build/Eidolon` with UBSan (`tfhe/tfhe#271`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/tfhe/tfhe/issues/271
- **Resolution**: Reported upstream at `tfhe/tfhe#271`.

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug17_lwe_external_noise_sio.cpp`](poc/poc_bug17_lwe_external_noise_sio.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/tfhe/poc/build.sh --run
```
