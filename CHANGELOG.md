# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This project has no
versioned releases yet; entries are grouped by date, newest first.

## [Unreleased]

### Documentation

- Separate the publication transcription, catalog checks and local observations, and record the limits of each in [data availability](data/paper/README.md).
- Rename the catalog plot from `fig8_bug_timeline.svg` to `table1_by_library.svg`; older local files remain untouched, and the local trend plot is marked as repetition 1.

## 2026-12-21 — Artifact packaging

### Added

- Minimal working example (MWE/PoC) suite covering all 20 Table 1 bugs, one compilable reproducer per library pinned to the exact Table 1 versions (OpenFHE v1.2.1, HElib v2.3.0, SEAL v4.1.2, TFHE v1.0.1), built with the same sanitizer stack as Eidolon.
- Linux Dockerfile and `.dockerignore` for reproducible builds.
- GitHub Actions CI workflow.
- `CITATION.cff`, `ARTIFACT.md`, and `SECURITY.md`.
- Offline arithmetic check that preserves the published values.
- All 9 paper reference tables rendered in the README, plus a workflow architecture diagram and a high-DPI Fig. 5 extracted from the paper PDF.

### Changed

- Parallelize Section 7 ablation trials across worker threads.
- Expand the ARTIFACT.md evaluation checklist, the SECURITY.md disclosure table, and README links.

### Removed

- Unmeasured per-entry discovery times from the bug catalog; the timeline figure is replaced by per-library bug counts. Corresponding unmeasured claims were also dropped from PoC headers.

## 2026-12-20 — Core artifact

### Added

- Noise-aware fuzzing mutator and full reproduction suite: build scripts, seeds, and experiment runners for RQ1 (bug finding), RQ2 (valid inputs), and RQ3 (coverage).
- Bug reports for all 20 Table 1 findings across OpenFHE, HElib, SEAL, and TFHE, including the catalog (`bugs.json`) and per-bug write-ups.
- Baseline harnesses for CLFuzz, Cryptofuzz, CDF, and Peach, plus a 5-tool comparison pipeline.
- Exporter for the published paper reference tables.
- MIT LICENSE.

### Fixed

- Align the baseline FHE API surface with the Eidolon adapters.

## 2025-09-10 — Initial commit

- Initial commit.
