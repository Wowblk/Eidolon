# Bug #16: BUG#732-2 (SEAL v4.1.2)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#16` |
| **Bug / CVE ID** | `BUG#732-2` |
| **Target Library** | SEAL `v4.1.2` (CKKS) |
| **Status** | **Fixed** |
| **Category** | Undefined Behavior / Float-to-Unsigned-Long Overflow |
| **Time to Find (Paper)** | 35,280.84s |
| **Detected By** | Eidolon + UBSan |
| **Detected By Baselines (Table 2)** | None (detected exclusively by Eidolon) |
| **Affected Location** | `native/src/seal/ckks.h:534:71 (CKKSEncoder::encode_internal)` |

## Description (Paper Table 1)

Undefined behavior in CKKS scheme due to infinity value conversion to unsigned long type.

## Root Cause

In Microsoft SEAL v4.1.2 (`native/src/seal/ckks.h:534`), after the overflowed `max_coeff_bit_count` check at line 512 is bypassed, `CKKSEncoder::encode_internal` executes `static_cast<std::uint64_t>(std::fabs(coeffd))` where `coeffd` is `inf`, invoking undefined behavior on conversion of `inf` to `unsigned long`.

## Code / Diagnostic Context

```cpp
// native/src/seal/ckks.h:534 (SEAL v4.1.2)
std::uint64_t coeffu = static_cast<std::uint64_t>(std::fabs(coeffd));
// UBSan: runtime error: inf is outside the range of representable values of type 'unsigned long'
```

## Detection & Verification

Detected by Eidolon + UBSan in SEAL CKKS encoding alongside Bug #15 (Paper Section 6.1, Bug Study 2; `microsoft/SEAL#732`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/microsoft/SEAL/issues/732
- **Resolution**: Fixed upstream (closed at `microsoft/SEAL#732`).

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug16_ckks_inf_uint64.cpp`](poc/poc_bug16_ckks_inf_uint64.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/seal/poc/build.sh --run
```
