# Bug #18: BUG#271-2 (TFHE v1.0.1)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#18` |
| **Bug / CVE ID** | `BUG#271-2` |
| **Target Library** | TFHE `v1.0.1` (TFHE) |
| **Status** | **Reported** |
| **Category** | Undefined Behavior / Signed Integer Overflow |
| **Time to Find (Paper)** | 1,024.55s |
| **Detected By** | Eidolon + UBSan |
| **Detected By Baselines (Table 2)** | CLFuzz, Cryptofuzz, Peach |
| **Affected Location** | `src/libtfhe/lwe-keyswitch-functions.cpp:206:50 (lweCreateKeySwitchKey)` |

## Description (Paper Table 1)

Signed integer overflow in lweCreateKeySwitchKey, which exceeds int32_t range.

## Root Cause

In TFHE v1.0.1 (`src/libtfhe/lwe-keyswitch-functions.cpp:206`), computing `Torus32 mess = (in_key->key[i]*h)*(1<<(32-(j+1)*basebit))` overflows signed `int32_t` (e.g., `2 * 1073741824`).

## Code / Diagnostic Context

```cpp
// src/libtfhe/lwe-keyswitch-functions.cpp:206 (TFHE v1.0.1)
Torus32 mess = (in_key->key[i]*h)*(1<<(32-(j+1)*basebit));
// UBSan: runtime error: signed integer overflow: 2 * 1073741824 cannot be represented in type 'int'
```

## Detection & Verification

Reproduced directly by running `FUZZ_LIB=TFHE FUZZ_MODE=TFHE ./build/Eidolon` during key generation with UBSan (`tfhe/tfhe#271`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/tfhe/tfhe/issues/271
- **Resolution**: Reported upstream at `tfhe/tfhe#271`.

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug18_lwe_kskey_sio.cpp`](poc/poc_bug18_lwe_kskey_sio.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/tfhe/poc/build.sh --run
```
