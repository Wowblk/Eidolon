# Bug #20: BUG#271-4 (TFHE v1.0.1)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#20` |
| **Bug / CVE ID** | `BUG#271-4` |
| **Target Library** | TFHE `v1.0.1` (TFHE) |
| **Status** | **Reported** |
| **Category** | Memory Safety / Heap-Buffer-Overflow |
| **Time to Find (Paper)** | 345.12s |
| **Detected By** | Eidolon + ASan |
| **Detected By Baselines (Table 2)** | CLFuzz, Cryptofuzz, Peach |
| **Affected Location** | `src/libtfhe/lwe-functions.cpp (lweCopy)` |

## Description (Paper Table 1)

A heap buffer overflow occurs in lweCopy function.

## Root Cause

In TFHE v1.0.1 (`src/libtfhe/lwe-functions.cpp`), `lweCopy` copies `params->n` elements between LWE samples without checking sample array bounds/dimension mismatch, triggering a heap-buffer-overflow under ASan.

## Code / Diagnostic Context

See upstream report: https://github.com/tfhe/tfhe/issues/271

## Detection & Verification

Detected by Eidolon + ASan during TFHE gate-bootstrapping arithmetic evaluation (`tfhe/tfhe#271`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/tfhe/tfhe/issues/271
- **Resolution**: Reported upstream at `tfhe/tfhe#271`.

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug20_lwecopy_hbo.cpp`](poc/poc_bug20_lwecopy_hbo.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/tfhe/poc/build.sh --run
```
