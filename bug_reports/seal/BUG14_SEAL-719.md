# Bug #14: BUG#719 (SEAL v4.1.2)

| Field | Value |
| --- | --- |
| **Table 1 Entry** | `#14` |
| **Bug / CVE ID** | `BUG#719` |
| **Target Library** | SEAL `v4.1.2` (Core / Util) |
| **Status** | **Fixed** |
| **Category** | C++ Conformance / Compilation Defect |
| **Time to Find (Paper)** | Compilation |
| **Detected By** | Eidolon Build / Compiler Check |
| **Detected By Baselines (Table 2)** | CLFuzz, Cryptofuzz, Peach |
| **Affected Location** | `native/src/seal/util/iterator.h (IterTuple)` |

## Description (Paper Table 1)

Invalid reference initialization in IterTuple construction due to missing appropriate constructor.

## Root Cause

In Microsoft SEAL v4.1.2 (`native/src/seal/util/iterator.h`), brace-initialization `{}` of `IterTuple` attempts invalid reference initialization due to a missing matching constructor when strict compiler diagnostics/checks are enabled.

## Code / Diagnostic Context

See upstream issue: https://github.com/microsoft/SEAL/issues/719

## Detection & Verification

Detected at compilation time when compiling Microsoft SEAL v4.1.2 with strict C++ check options.

## Upstream References & Resolution

- **Upstream Issue**: https://github.com/microsoft/SEAL/issues/719
- **Resolution**: Fixed upstream (closed at `microsoft/SEAL#719`).

## Minimal Reproducer (PoC)

A compilable minimal reproducer for this bug (pinned to the Table 1 library version) lives at [`poc_bug14_itertuple_brace_init.cpp`](poc/poc_bug14_itertuple_brace_init.cpp). Build and run it (with the Eidolon sanitizer stack) via [`poc/build.sh`](poc/build.sh):

```bash
bash bug_reports/seal/poc/build.sh --run
```
