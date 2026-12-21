---
name: New bug in an upstream FHE library
about: You found a previously unknown defect in OpenFHE, SEAL, HElib, or TFHE using Eidolon
title: ""
labels: fhe-library-bug
assignees: ""
---

## Target library and version

e.g. OpenFHE v1.2.1, SEAL v4.1.2, HElib v2.3.0, TFHE v1.0.1 — include the exact tag or commit.

## Affected scheme / mode

e.g. CKKS, BFV, BGV, BinFHE, TFHE gate bootstrapping.

## Summary

One or two sentences: what operation misbehaves and how it manifests (sanitizer finding, crash, or decrypted-value mismatch between equivalent expressions).

## Minimal reproducer

Attach or link a single self-contained `.cpp` file that triggers the bug against the pinned library version, following the pattern of the existing reproducers under `bug_reports/<library>/poc/` (see for example `bug_reports/tfhe/poc/poc_bug20_lwecopy_hbo.cpp`). It must build with the sanitizer stack used by Eidolon (`-fsanitize=address,undefined,signed-integer-overflow`) against the libraries installed by `scripts/build_deps.sh`.

```cpp

```

## Sanitizer or oracle output

Paste the ASan/UBSan report, the SIGSEGV backtrace, or the observed mismatch between equivalent expressions.

```text

```

## How Eidolon found it

Which configuration (`FUZZ_LIB`, `FUZZ_MODE`, mutator), and roughly how the input was derived, if known.

## Reported upstream?

Has this been reported to the library maintainers? If yes, link the upstream issue. If you would like the Eidolon authors to coordinate disclosure, say so here.

## Additional context
