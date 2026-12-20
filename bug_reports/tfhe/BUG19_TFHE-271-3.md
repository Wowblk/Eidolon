# Bug #19: BUG#271-3 (TFHE v1.0.1)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#19` |
| **Bug / CVE ID** | `BUG#271-3` |
| **Target Library** | TFHE `v1.0.1` (TFHE) |
| **Status** | **Reported** |
| **Category** | Undefined Behavior / Signed Integer Overflow |
| **Time to Find (Paper)** | 182.45s |
| **Detected By** | Eidolon + UBSan |
| **Detected By Baselines (Table 2)** | CLFuzz, Cryptofuzz, Peach |
| **Affected Location** | `src/libtfhe/tgsw-functions.cpp:122:60 (tGswAddMuIntH)` |

## Description (Paper Table 1)

Signed integer overflow in tGswAddMuIntH, which exceeds int32_t range.

## Root Cause

In TFHE v1.0.1 (`src/libtfhe/tgsw-functions.cpp:122`), `tGswAddMuIntH` adds `message * h[i]` directly into a signed `Torus32` (`int32_t`) coefficient, overflowing `INT32_MAX`.

## Code / Diagnostic Context

```cpp
// src/libtfhe/tgsw-functions.cpp:122 (TFHE v1.0.1)
result->bloc_sample[bloc][i].a[bloc].coefsT[0] += message * h[i];
// UBSan: runtime error: signed integer overflow: ... cannot be represented in type 'int'
```

## Detection & Verification

Reproduced directly by running `FUZZ_LIB=TFHE FUZZ_MODE=TFHE ./build/Eidolon` with UBSan (`tfhe/tfhe#271`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/tfhe/tfhe/issues/271
- **Resolution**: Reported upstream at `tfhe/tfhe#271`.

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug19_tgsw_addmuint_sio.cpp`](poc/poc_bug19_tgsw_addmuint_sio.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/tfhe/poc/build.sh --run
```
