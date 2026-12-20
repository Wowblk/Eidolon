# Bug #13: BUG#521 (HElib v2.3.0)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#13` |
| **Bug / CVE ID** | `BUG#521` |
| **Target Library** | HElib `v2.3.0` (CKKS) |
| **Status** | **Reported** |
| **Category** | Null Pointer Reference / DoS (SIGSEGV) |
| **Time to Find (Paper)** | 48,600.45s |
| **Detected By** | Eidolon |
| **Detected By Baselines (Table 2)** | None (detected exclusively by Eidolon) |
| **Affected Location** | `HElib logging / static ContextBuilder<CKKS> initialization` |

## Description (Paper Table 1)

Segmentation fault in HElib logging due to null pointer reference binding in ostream.

## Root Cause

In HElib v2.3.0, constructing a `ContextBuilder<CKKS>` at global/static initialization time invokes HElib's logging subsystem before the underlying `std::ostream` pointer is initialized, binding a null pointer reference and causing SIGSEGV.

## Code / Diagnostic Context

See upstream report: https://github.com/homenc/HElib/issues/521

## Detection & Verification

Detected during CKKS context parameter initialization in HElib v2.3.0 (`homenc/HElib#521`).

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/homenc/HElib/issues/521
- **Resolution**: Reported upstream at `homenc/HElib#521`.
