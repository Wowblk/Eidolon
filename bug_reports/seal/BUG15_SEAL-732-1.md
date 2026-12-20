# Bug #15: BUG#732-1 (SEAL v4.1.2)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#15` |
| **Bug / CVE ID** | `BUG#732-1` |
| **Target Library** | SEAL `v4.1.2` (CKKS) |
| **Status** | **Fixed** |
| **Category** | Undefined Behavior / Float-to-Int Overflow |
| **Time to Find (Paper)** | 15,102.15s |
| **Detected By** | Eidolon + UBSan |
| **Detected By Baselines (Table 2)** | None (detected exclusively by Eidolon) |
| **Affected Location** | `native/src/seal/ckks.h:512:56 (CKKSEncoder::encode_internal)` |

## Description (Paper Table 1)

Undefined behavior in CKKS scheme due to infinity value conversion to int type.

## Root Cause

In Microsoft SEAL v4.1.2 (`native/src/seal/ckks.h:512`), `CKKSEncoder::encode_internal` computes `static_cast<int>(std::ceil(std::log2(std::max<>(max_coeff, 1.0)))) + 1`. When the inverse FFT over extreme double inputs produces `max_coeff = +inf`, `std::log2(inf)` yields `inf`, and casting `inf` to `int` invokes undefined behavior caught by UBSan.

## Code / Diagnostic Context

```cpp
// native/src/seal/ckks.h:512 (SEAL v4.1.2)
int max_coeff_bit_count = static_cast<int>(std::ceil(std::log2(std::max<>(max_coeff, 1.0)))) + 1;
// UBSan: runtime error: inf is outside the range of representable values of type 'int'
```

## Detection & Verification

Detected by Eidolon + UBSan in SEAL CKKS encoding with extreme floating-point boundary vectors (Paper Section 6.1, Bug Study 2; `microsoft/SEAL#732`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/microsoft/SEAL/issues/732
- **Resolution**: Fixed upstream (closed at `microsoft/SEAL#732`).

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug15_ckks_inf_int.cpp`](poc/poc_bug15_ckks_inf_int.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/seal/poc/build.sh --run
```
